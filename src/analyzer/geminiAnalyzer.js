import dotenv from 'dotenv';
import path from 'path';
import { fileURLToPath } from 'url';
import {
    MAX_GEMINI_BATCH_CHARS,
    MAX_GEMINI_SNIPPET_CHARS,
    SYSTEM_PROMPT_EN,
    buildUserPrompt,
    resolveVerifiedEvidence,
    sanitizeCodeBlock,
    synthesizeBatchImpact
} from './llmPrompts.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

dotenv.config({ path: path.resolve(__dirname, '../../.env'), quiet: true });

const GEMINI_API_BASE = 'https://generativelanguage.googleapis.com/v1beta';
const GEMINI_TIMEOUT_MS = Number(process.env.GEMINI_TIMEOUT_MS) || 90000;
const GEMINI_MIN_INTERVAL_MS = Number(process.env.GEMINI_MIN_INTERVAL_MS) || 4500;
const MAX_RETRY_WAIT_MS = 20000;

const GEMINI_RESPONSE_SCHEMA = {
    type: 'OBJECT',
    properties: {
        status: {
            type: 'STRING',
            enum: ['affected', 'not_affected', 'needs_review']
        },
        evidence_lines: {
            type: 'ARRAY',
            items: {
                type: 'OBJECT',
                properties: {
                    snippet_id: { type: 'INTEGER' },
                    line: { type: 'INTEGER' },
                    status: {
                        type: 'STRING',
                        enum: ['affected', 'needs_review']
                    }
                },
                required: ['snippet_id', 'line', 'status']
            }
        },
        summary: { type: 'STRING' },
        action: { type: 'STRING' }
    },
    required: ['status', 'evidence_lines', 'summary', 'action']
};

export class GeminiQuotaError extends Error {
    constructor(message, retryable = false) {
        super(message);
        this.name = 'GeminiQuotaError';
        this.isQuotaError = true;
        this.retryable = retryable;
    }
}

let lastGeminiRequestAt = 0;

function sleep(ms) {
    return new Promise((resolve) => setTimeout(resolve, ms));
}

export function getGeminiApiKey() {
    return String(process.env.GEMINI_API_KEY ?? '').trim();
}

export function getGeminiModelName() {
    return String(process.env.GEMINI_MODEL ?? 'gemini-3.5-flash-lite').trim() || 'gemini-3.5-flash-lite';
}

export function hasGeminiKey() {
    return getGeminiApiKey().length > 0;
}

// Gemini는 컨텍스트가 크므로 25스니펫을 기본 1배치(최대 60,000자)로 통합
export function packGeminiBatches(snippets, maxBatchChars = MAX_GEMINI_BATCH_CHARS) {
    const batches = [];
    let current = [];
    let currentChars = 0;

    for (const s of snippets) {
        const safeCode = sanitizeCodeBlock(s.codeBlock, MAX_GEMINI_SNIPPET_CHARS);
        const estChars = safeCode.length + String(s.file ?? '').length + 80;

        if (current.length > 0 && currentChars + estChars > maxBatchChars) {
            batches.push(current.map((item, idx) => ({ ...item, id: idx + 1 })));
            current = [];
            currentChars = 0;
        }

        current.push({
            ...s,
            codeBlock: safeCode
        });
        currentChars += estChars;
    }

    if (current.length > 0) {
        batches.push(current.map((item, idx) => ({ ...item, id: idx + 1 })));
    }

    return batches;
}

function parseRetryDelayMs(errText) {
    try {
        const json = JSON.parse(errText);
        const details = json?.error?.details;
        if (Array.isArray(details)) {
            for (const d of details) {
                const raw = String(d?.retryDelay ?? '').trim();
                const m = raw.match(/^([\d.]+)s$/i);
                if (m) return Math.ceil(Number(m[1]) * 1000);
            }
        }
    }
    catch {
        // ignore JSON parse failure
    }
    const textMatch = String(errText ?? '').match(/retry in\s+([\d.]+)s/i);
    if (textMatch) return Math.ceil(Number(textMatch[1]) * 1000);
    return null;
}

function isDailyQuotaExhausted(errText) {
    const lower = String(errText ?? '').toLowerCase();
    return (
        lower.includes('perday') ||
        lower.includes('per_day') ||
        lower.includes('daily') ||
        lower.includes('requestsperday')
    );
}

// Gemini API 키 및 지정 모델 메타데이터 접근 점검 (토큰 소모 없음)
export async function checkGeminiReady() {
    const apiKey = getGeminiApiKey();
    const model = getGeminiModelName();
    if (!apiKey) {
        return {
            result: false,
            data: 'GEMINI_API_KEY가 설정되지 않았습니다.'
        };
    }

    try {
        const url = `${GEMINI_API_BASE}/models/${encodeURIComponent(model)}?key=${encodeURIComponent(apiKey)}`;
        const res = await fetch(url, { signal: AbortSignal.timeout(8000) });
        if (!res.ok) {
            const body = await res.text().catch(() => '');
            throw new Error(`Gemini 모델 확인 실패 (HTTP ${res.status}): ${body.slice(0, 240)}`);
        }
        return {
            result: true,
            data: { provider: 'gemini', model }
        };
    }
    catch (error) {
        return {
            result: false,
            data: error.message
        };
    }
}

async function callGeminiSingleChunk(vuln, context, chunkSnippets, batchIdx, totalBatches, retried429 = false) {
    const apiKey = getGeminiApiKey();
    const model = getGeminiModelName();
    if (!apiKey) {
        throw new Error('GEMINI_API_KEY가 설정되지 않았습니다.');
    }

    // 무료 티어 RPM 보호용 최소 호출 간격 유지
    const sinceLast = Date.now() - lastGeminiRequestAt;
    if (lastGeminiRequestAt > 0 && sinceLast < GEMINI_MIN_INTERVAL_MS) {
        await sleep(GEMINI_MIN_INTERVAL_MS - sinceLast);
    }
    lastGeminiRequestAt = Date.now();

    const userPrompt = buildUserPrompt(vuln, context, chunkSnippets, batchIdx, totalBatches, 2400);
    const url = `${GEMINI_API_BASE}/models/${encodeURIComponent(model)}:generateContent?key=${encodeURIComponent(apiKey)}`;

    const startTime = Date.now();
    const response = await fetch(url, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        signal: AbortSignal.timeout(GEMINI_TIMEOUT_MS),
        body: JSON.stringify({
            systemInstruction: {
                parts: [{ text: SYSTEM_PROMPT_EN }]
            },
            contents: [
                {
                    role: 'user',
                    parts: [{ text: userPrompt }]
                }
            ],
            generationConfig: {
                temperature: 0.1,
                responseMimeType: 'application/json',
                responseSchema: GEMINI_RESPONSE_SCHEMA
            }
        })
    });

    if (!response.ok) {
        const errBody = await response.text().catch(() => '');
        if (response.status === 429) {
            const dailyExhausted = isDailyQuotaExhausted(errBody);
            const retryMs = parseRetryDelayMs(errBody);
            if (!dailyExhausted && !retried429 && retryMs !== null && retryMs <= MAX_RETRY_WAIT_MS) {
                await sleep(retryMs + 500);
                return callGeminiSingleChunk(vuln, context, chunkSnippets, batchIdx, totalBatches, true);
            }
            throw new GeminiQuotaError(
                `Gemini API 무료 한도 초과 (HTTP 429): ${errBody.slice(0, 260)}`,
                !dailyExhausted
            );
        }
        if (response.status === 503 && !retried429) {
            await sleep(2500);
            return callGeminiSingleChunk(vuln, context, chunkSnippets, batchIdx, totalBatches, true);
        }
        throw new Error(`Gemini API 호출 실패 (HTTP ${response.status}): ${errBody.slice(0, 300)}`);
    }

    const rawData = await response.json();
    const elapsedMs = Date.now() - startTime;
    const rawText = rawData?.candidates?.[0]?.content?.parts
        ?.filter((p) => !p?.thought && typeof p?.text === 'string')
        .map((p) => p.text)
        .join('')
        .trim() || '{}';

    const parsed = JSON.parse(rawText);
    const status = ['affected', 'not_affected', 'needs_review'].includes(parsed.status)
        ? parsed.status
        : 'needs_review';
    const evidence = status === 'not_affected'
        ? []
        : resolveVerifiedEvidence(parsed.evidence_lines, chunkSnippets, status);

    return {
        status,
        evidence,
        summary: String(parsed.summary ?? '').trim(),
        action: String(parsed.action ?? '').trim(),
        metrics: {
            elapsedMs,
            promptTokens: rawData?.usageMetadata?.promptTokenCount ?? 0,
            outputTokens: rawData?.usageMetadata?.candidatesTokenCount ?? 0
        }
    };
}

export async function judgeWithGemini(vuln, context, options = {}) {
    const allSnippets = Array.isArray(context.snippets) ? context.snippets : [];
    const chunks = packGeminiBatches(allSnippets);
    const onBatchProgress = typeof options.onBatchProgress === 'function' ? options.onBatchProgress : null;

    const batchResults = [];
    let totalElapsedMs = 0;
    let totalPromptTokens = 0;
    let totalOutputTokens = 0;

    for (let b = 0; b < chunks.length; b++) {
        if (onBatchProgress) {
            await onBatchProgress({
                batchIndex: b + 1,
                totalBatches: chunks.length,
                batchSnippets: chunks[b].length
            });
        }
        const res = await callGeminiSingleChunk(vuln, context, chunks[b], b, chunks.length);
        batchResults.push(res);
        totalElapsedMs += res.metrics.elapsedMs;
        totalPromptTokens += res.metrics.promptTokens;
        totalOutputTokens += res.metrics.outputTokens;
    }

    const impact = synthesizeBatchImpact(vuln, context, allSnippets, batchResults, chunks.length);

    return {
        impact,
        metrics: {
            provider: 'gemini',
            model: getGeminiModelName(),
            elapsedMs: totalElapsedMs,
            promptTokens: totalPromptTokens,
            outputTokens: totalOutputTokens,
            batchCount: chunks.length
        }
    };
}
