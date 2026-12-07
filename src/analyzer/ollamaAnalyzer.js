import dotenv from 'dotenv';
import path from 'path';
import { fileURLToPath } from 'url';
import {
    MAX_OLLAMA_BATCH_CHARS,
    MAX_OLLAMA_SNIPPET_CHARS,
    SYSTEM_PROMPT_EN,
    buildUserPrompt,
    resolveVerifiedEvidence,
    sanitizeCodeBlock,
    synthesizeBatchImpact
} from './llmPrompts.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

dotenv.config({ path: path.resolve(__dirname, '../../.env'), quiet: true });

const OLLAMA_BASE_URL = (process.env.OLLAMA_BASE_URL || 'http://127.0.0.1:11434').replace(/\/+$/, '');
const OLLAMA_MODEL = (process.env.OLLAMA_MODEL || 'qwen3.5:4b').trim();
const OLLAMA_TIMEOUT_MS = Number(process.env.OLLAMA_TIMEOUT_MS) || 180000;
const OLLAMA_NUM_CTX = Number(process.env.OLLAMA_NUM_CTX) || 8192;

const SNIPPET_BATCH_SIZE = 5;

const RESPONSE_SCHEMA = {
    type: 'object',
    properties: {
        status: {
            type: 'string',
            enum: ['affected', 'not_affected', 'needs_review']
        },
        evidence_lines: {
            type: 'array',
            items: {
                type: 'object',
                properties: {
                    snippet_id: { type: 'integer' },
                    line: { type: 'integer' },
                    status: {
                        type: 'string',
                        enum: ['affected', 'needs_review']
                    }
                },
                required: ['snippet_id', 'line', 'status']
            }
        },
        summary: { type: 'string' },
        action: { type: 'string' }
    },
    required: ['status', 'evidence_lines', 'summary', 'action']
};

// 스니펫 배열을 최대 5개 AND 문자 예산(MAX_OLLAMA_BATCH_CHARS) 기준으로 안전하게 배치 분할
export function packSnippetBatches(
    snippets,
    maxPerBatch = SNIPPET_BATCH_SIZE,
    maxBatchChars = MAX_OLLAMA_BATCH_CHARS
) {
    const batches = [];
    let current = [];
    let currentChars = 0;

    for (const s of snippets) {
        const safeCode = sanitizeCodeBlock(s.codeBlock, MAX_OLLAMA_SNIPPET_CHARS);
        const estChars = safeCode.length + String(s.file ?? '').length + 80;

        if (current.length > 0 && (current.length >= maxPerBatch || currentChars + estChars > maxBatchChars)) {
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

function isContextOverflowError(err) {
    const msg = String(err?.message ?? '').toLowerCase();
    return msg.includes('context length') || msg.includes('too long') || msg.includes('prompt is longer');
}

// 로컬 Ollama 서버 연결 상태 및 모델 존재 여부 점검
export async function checkOllamaReady() {
    try {
        const res = await fetch(`${OLLAMA_BASE_URL}/api/tags`, {
            signal: AbortSignal.timeout(5000)
        });
        if (!res.ok) {
            throw new Error(`Ollama 응답 오류 (HTTP ${res.status})`);
        }
        const data = await res.json();
        const models = (data.models ?? []).map((m) => m.name);
        const matched = models.some((name) => name === OLLAMA_MODEL || name.startsWith(`${OLLAMA_MODEL}:`));
        if (!matched) {
            throw new Error(`설치된 Ollama 모델 목록([${models.join(', ')}])에 '${OLLAMA_MODEL}' 모델이 없습니다.`);
        }
        return {
            result: true,
            data: { provider: 'ollama', baseUrl: OLLAMA_BASE_URL, model: OLLAMA_MODEL }
        };
    }
    catch (error) {
        return {
            result: false,
            data: error.message
        };
    }
}

export function getOllamaModelName() {
    return OLLAMA_MODEL;
}

async function callOllamaSingleChunk(vuln, context, chunkSnippets, batchIdx, totalBatches) {
    const userPrompt = buildUserPrompt(vuln, context, chunkSnippets, batchIdx, totalBatches, 1400);

    const startTime = Date.now();
    const response = await fetch(`${OLLAMA_BASE_URL}/api/chat`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        signal: AbortSignal.timeout(OLLAMA_TIMEOUT_MS),
        body: JSON.stringify({
            model: OLLAMA_MODEL,
            stream: false,
            think: false,
            format: RESPONSE_SCHEMA,
            options: {
                temperature: 0.1,
                num_ctx: OLLAMA_NUM_CTX
            },
            messages: [
                { role: 'system', content: SYSTEM_PROMPT_EN },
                { role: 'user', content: userPrompt }
            ]
        })
    });

    if (!response.ok) {
        const errBody = await response.text().catch(() => '');
        throw new Error(`Ollama API 호출 실패 (HTTP ${response.status}): ${errBody}`);
    }

    const rawData = await response.json();
    const elapsedMs = Date.now() - startTime;
    const parsed = JSON.parse(rawData?.message?.content || '{}');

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
            promptTokens: rawData?.prompt_eval_count ?? 0,
            outputTokens: rawData?.eval_count ?? 0
        }
    };
}

// 컨텍스트 초과(HTTP 400) 발생 시 자동으로 배치를 절반 분할(또는 단일 스니펫 축소)해 재시도
async function judgeChunkResilient(vuln, context, chunkSnippets, batchIdx, totalBatches, trimDepth = 0) {
    try {
        const res = await callOllamaSingleChunk(vuln, context, chunkSnippets, batchIdx, totalBatches);
        return [res];
    }
    catch (err) {
        if (!isContextOverflowError(err)) {
            throw err;
        }
        if (chunkSnippets.length > 1) {
            const mid = Math.ceil(chunkSnippets.length / 2);
            const left = chunkSnippets.slice(0, mid).map((s, idx) => ({ ...s, id: idx + 1 }));
            const right = chunkSnippets.slice(mid).map((s, idx) => ({ ...s, id: idx + 1 }));
            const leftRes = await judgeChunkResilient(vuln, context, left, batchIdx, totalBatches, trimDepth);
            const rightRes = await judgeChunkResilient(vuln, context, right, batchIdx, totalBatches, trimDepth);
            return [...leftRes, ...rightRes];
        }
        if (trimDepth < 2 && chunkSnippets.length === 1) {
            const nextLimit = trimDepth === 0 ? 1100 : 500;
            const shrunk = [{
                ...chunkSnippets[0],
                id: 1,
                codeBlock: sanitizeCodeBlock(chunkSnippets[0].codeBlock, nextLimit)
            }];
            return judgeChunkResilient(vuln, context, shrunk, batchIdx, totalBatches, trimDepth + 1);
        }
        throw err;
    }
}

// 추출된 모든 코드 스니펫을 최대 5개(문자 예산 준수) 배치로 끝까지 전수 검사하고 결과를 통합
export async function judgeWithOllama(vuln, context, options = {}) {
    const allSnippets = Array.isArray(context.snippets) ? context.snippets : [];
    const chunks = packSnippetBatches(allSnippets);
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
        const subResults = await judgeChunkResilient(vuln, context, chunks[b], b, chunks.length);
        for (const res of subResults) {
            batchResults.push(res);
            totalElapsedMs += res.metrics.elapsedMs;
            totalPromptTokens += res.metrics.promptTokens;
            totalOutputTokens += res.metrics.outputTokens;
        }
    }

    const impact = synthesizeBatchImpact(vuln, context, allSnippets, batchResults, chunks.length);

    return {
        impact,
        metrics: {
            provider: 'ollama',
            model: OLLAMA_MODEL,
            elapsedMs: totalElapsedMs,
            promptTokens: totalPromptTokens,
            outputTokens: totalOutputTokens,
            batchCount: chunks.length
        }
    };
}
