import dotenv from 'dotenv';
import path from 'path';
import { fileURLToPath } from 'url';
import {
    checkGeminiReady,
    getGeminiModelName,
    hasGeminiKey,
    judgeWithGemini,
    packGeminiBatches
} from './geminiAnalyzer.js';
import {
    checkOllamaReady,
    getOllamaModelName,
    judgeWithOllama,
    packSnippetBatches
} from './ollamaAnalyzer.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

dotenv.config({ path: path.resolve(__dirname, '../../.env'), quiet: true });

export function getLlmProviderMode() {
    const raw = String(process.env.LLM_PROVIDER ?? 'auto').trim().toLowerCase();
    if (raw === 'gemini' || raw === 'ollama' || raw === 'auto') return raw;
    return 'auto';
}

export async function checkLlmReady() {
    const mode = getLlmProviderMode();

    if (mode === 'ollama') {
        const ol = await checkOllamaReady();
        if (!ol.result) return ol;
        return {
            result: true,
            data: {
                mode,
                primary: 'ollama',
                fallback: null,
                label: `Ollama (${ol.data.model} @ ${ol.data.baseUrl})`,
                model: ol.data.model
            }
        };
    }

    if (mode === 'gemini') {
        const gm = await checkGeminiReady();
        if (!gm.result) return gm;
        return {
            result: true,
            data: {
                mode,
                primary: 'gemini',
                fallback: null,
                label: `Gemini (${gm.data.model})`,
                model: gm.data.model
            }
        };
    }

    // auto: GEMINI_API_KEY가 있으면 Gemini 우선 + Ollama 폴백 준비, 없으면 Ollama 단독
    const [gm, ol] = await Promise.all([
        hasGeminiKey() ? checkGeminiReady() : Promise.resolve({ result: false, data: 'GEMINI_API_KEY 미설정' }),
        checkOllamaReady()
    ]);

    if (gm.result) {
        const fbLabel = ol.result ? ` + 폴백 Ollama (${ol.data.model})` : ' (로컬 Ollama 폴백 미연결)';
        return {
            result: true,
            data: {
                mode,
                primary: 'gemini',
                fallback: ol.result ? 'ollama' : null,
                label: `Gemini (${gm.data.model})${fbLabel}`,
                model: gm.data.model
            }
        };
    }

    if (ol.result) {
        return {
            result: true,
            data: {
                mode,
                primary: 'ollama',
                fallback: null,
                label: `Ollama (${ol.data.model} @ ${ol.data.baseUrl})`,
                model: ol.data.model
            }
        };
    }

    return {
        result: false,
        data: `사용 가능한 LLM이 없습니다. Gemini: ${gm.data} / Ollama: ${ol.data}`
    };
}

// 작업 단위로 프로바이더 상태(Gemini 429 일일 한도 시 자동 Ollama 전환)를 추적하는 세션 생성
export function createLlmSession(readyInfo) {
    let activeProvider = readyInfo?.primary || (getLlmProviderMode() === 'gemini' ? 'gemini' : 'ollama');
    const canFallbackToOllama = readyInfo?.fallback === 'ollama';
    const usedModels = new Set();

    return {
        getActiveProvider() {
            return activeProvider;
        },

        estimateBatchCount(snippets) {
            const list = Array.isArray(snippets) ? snippets : [];
            if (activeProvider === 'gemini') {
                return Math.max(1, packGeminiBatches(list).length);
            }
            return Math.max(1, packSnippetBatches(list).length);
        },

        getSummaryModelName() {
            if (usedModels.size > 0) {
                return [...usedModels].join(' + ');
            }
            return activeProvider === 'gemini' ? getGeminiModelName() : getOllamaModelName();
        },

        async judge(vuln, context, options = {}) {
            const onFallback = typeof options.onFallback === 'function' ? options.onFallback : null;

            if (activeProvider === 'gemini') {
                try {
                    const res = await judgeWithGemini(vuln, context, options);
                    usedModels.add(res.metrics.model);
                    return res;
                }
                catch (err) {
                    if (!canFallbackToOllama) {
                        throw err;
                    }
                    // 일일 한도(RPD) 소진(retryable === false) 시에만 남은 작업 전체를 Ollama로 전환;
                    // 일시 분당(RPM) 429는 이번 1건만 Ollama로 처리해 1분 쿨다운 후 다음 건에서 Gemini 자동 복귀
                    const reason = String(err?.message ?? err);
                    const isPermanentDailyQuota = err?.isQuotaError && err?.retryable === false;
                    if (isPermanentDailyQuota || /fetch failed/i.test(reason)) {
                        activeProvider = 'ollama';
                    }
                    if (onFallback) {
                        onFallback({ reason, switchedPermanently: activeProvider === 'ollama' });
                    }
                    const fallbackRes = await judgeWithOllama(vuln, context, options);
                    usedModels.add(fallbackRes.metrics.model);
                    return fallbackRes;
                }
            }

            const res = await judgeWithOllama(vuln, context, options);
            usedModels.add(res.metrics.model);
            return res;
        }
    };
}
