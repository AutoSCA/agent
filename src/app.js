import dotenv from 'dotenv';
import path from 'path';
import { fileURLToPath } from 'url';
import { downloadGithub } from './utils/downloadGithub.js';
import { deletePath } from './utils/deletePath.js';
import { saveJson } from './utils/saveJson.js';
import { readSandboxById } from './utils/readDynamo.js';
import { readReportDynamo } from './utils/readReportDynamo.js';
import { putAgentReportDynamo, updateAgentProgress } from './utils/agentDynamo.js';
import { buildRepoIndex, extractVulnContext } from './analyzer/extractContext.js';
import { checkLlmReady, createLlmSession } from './analyzer/llmRouter.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

dotenv.config({ path: path.resolve(__dirname, '../.env'), quiet: true });

const BASE_DOWNLOAD_DIR = (process.env.DOWNLOAD_DIR || './downloads').replace(/\/+$/, '');
const BASE_RESULT_DIR = (process.env.RESULT_DIR || './results').replace(/\/+$/, '');
const ENABLE_LOG = String(process.env.ENABLE_LOG ?? 'true').toLowerCase() === 'true';

const log = (...args) => { if (ENABLE_LOG) console.log(...args); };
const logError = (...args) => { if (ENABLE_LOG) console.error(...args); };

// 단일 sandbox_uuid 에 대해 GitHub 소스코드 및 Sandbox 점검 결과를 내려받아 LLM 영향도 분석 수행
// options.persistToDynamo === true 이면 DynamoDB 상태 갱신 및 AI 보고서 저장 수행 (server.js 워커 모드)
export async function runAgent(sandboxUuid, options = {}) {
    const uuid = String(sandboxUuid ?? '').trim();
    if (!uuid) {
        return { result: false, data: 'sandbox_uuid 값이 비어있습니다.' };
    }

    const persistToDynamo = Boolean(options.persistToDynamo);
    const saveLocal = options.saveLocal ?? !persistToDynamo;
    const downloadPath = `${BASE_DOWNLOAD_DIR}/${uuid}`;
    const resultPath = `${BASE_RESULT_DIR}/${uuid}/result-agent.json`;
    const maxLlmCalls = Number.isInteger(options.maxLlmCalls) && options.maxLlmCalls >= 0
        ? options.maxLlmCalls
        : Infinity;

    const reportProgress = async (fields) => {
        if (!persistToDynamo) return;
        const res = await updateAgentProgress(uuid, fields);
        if (!res.result) {
            logError(`[${uuid}] DynamoDB 진행 상태 갱신 실패:`, res.data);
        }
    };

    const totalStart = Date.now();
    let llmTotal = 0;
    let llmProcessed = 0;

    try {
        // 1. LLM 프로바이더(Gemini / Ollama) 준비 상태 확인
        await reportProgress({
            agent_phase: 'report',
            processed_vulns: 0,
            total_vulns: 0,
            current_vuln_id: null,
            percent: 0,
            error_message: null
        });

        const llmCheck = await checkLlmReady();
        if (!llmCheck.result) {
            throw new Error(`LLM 준비 실패: ${llmCheck.data}`);
        }
        const llmSession = createLlmSession(llmCheck.data);
        log(`[${uuid}] LLM 연결 확인 완료: ${llmCheck.data.label}`);

        // 2. DynamoDB 에서 Sandbox 메타데이터(github_url) 및 정규화 보고서 JSON 동시 다운로드 (읽기 전용)
        log(`[${uuid}] Sandbox 점검 정보 및 보고서 조회 중...`);
        const [sandboxRes, reportRes] = await Promise.all([
            readSandboxById(uuid),
            readReportDynamo(uuid)
        ]);

        if (!sandboxRes.result) {
            throw new Error(`Sandbox 메타데이터 조회 실패: ${sandboxRes.data}`);
        }
        if (!reportRes.result) {
            throw new Error(`Sandbox 보고서 조회 실패: ${reportRes.data}`);
        }

        const githubUrl = sandboxRes.data.github_url;
        const report = reportRes.data;
        const vulnerabilities = Array.isArray(report?.vulnerabilities) ? report.vulnerabilities : [];

        log(`[${uuid}] 대상 저장소: ${githubUrl} (탐지된 취약점: ${vulnerabilities.length}건)`);

        // 3. GitHub 저장소 소스코드 다운로드
        await reportProgress({
            agent_phase: 'source',
            total_vulns: 0,
            processed_vulns: 0,
            current_vuln_id: null,
            percent: 0
        });

        await deletePath(downloadPath);
        const dlStart = Date.now();
        const downloadRes = await downloadGithub(githubUrl, downloadPath);
        if (!downloadRes.result) {
            throw new Error(`GitHub 소스코드 다운로드 실패: ${downloadRes.data}`);
        }
        log(`[${uuid}] 소스코드 다운로드 완료 (${((Date.now() - dlStart) / 1000).toFixed(1)}s)`);

        // 4. 저장소 소스코드 인덱싱 (1회 순회)
        await reportProgress({
            agent_phase: 'indexing',
            total_vulns: 0,
            processed_vulns: 0,
            current_vuln_id: null,
            percent: 0
        });

        const idxStart = Date.now();
        const repoIndex = await buildRepoIndex(downloadRes.data);
        log(`[${uuid}] 코드 인덱싱 완료: 소스 파일 ${repoIndex.sourceFiles.length}개 (${Date.now() - idxStart}ms)`);

        // 5. 취약점별 2단계 하이브리드(정적 도달성 필터 + Ollama LLM 문맥 판정) 분석
        //    직접 import(direct)된 취약점을 간접 의존성(transitive)보다 우선 추론하되 최종 배열 순서는 유지
        const repoName = String(githubUrl ?? '')
            .trim()
            .replace(/\.git$/i, '')
            .replace(/\/+$/, '')
            .split('/')
            .pop() || '';
        const contextCache = new Map();
        const llmJudgmentCache = new Map();
        const contexts = vulnerabilities.map((vuln) => {
            const pkgKey = `${vuln?.id ?? ''}:${vuln?.package?.ecosystem ?? ''}:${vuln?.package?.name ?? ''}:${vuln?.package?.version ?? ''}`;
            let context = contextCache.get(pkgKey);
            if (!context) {
                context = extractVulnContext(repoIndex, vuln, { repoName });
                contextCache.set(pkgKey, context);
            }
            return context;
        });

        const executionOrder = vulnerabilities
            .map((_, idx) => idx)
            .sort((a, b) => {
                const ca = contexts[a];
                const cb = contexts[b];
                const prio = (c) => (!c.reachable ? 0 : c.matchMode === 'direct' ? 1 : 2);
                return prio(ca) - prio(cb) || a - b;
            });

        // 실제 LLM 추론이 필요한 고유 취약점 건수(M) 사전 집계 (정적 필터/중복 캐시 제외)
        const uniqueLlmKeys = new Set();
        for (let idx = 0; idx < vulnerabilities.length; idx++) {
            const ctx = contexts[idx];
            if (!ctx.reachable) continue;
            const v = vulnerabilities[idx];
            const key = `${v.id}:${v?.package?.ecosystem ?? ''}:${v?.package?.name ?? ''}:${ctx.dependencyChain ?? ''}`;
            uniqueLlmKeys.add(key);
        }
        llmTotal = Math.min(uniqueLlmKeys.size, maxLlmCalls);
        log(`[${uuid}] 정적 필터 완료: 전체 ${vulnerabilities.length}건 중 LLM 검증 대상 ${llmTotal}건`);

        const analyzedVulnerabilities = new Array(vulnerabilities.length);
        const counts = {
            total: vulnerabilities.length,
            affected: 0,
            not_affected: 0,
            needs_review: 0,
            staticFiltered: 0,
            llmAnalyzed: 0
        };
        let llmCallsUsed = 0;

        for (const i of executionOrder) {
            const vuln = vulnerabilities[i];
            const context = contexts[i];
            const llmDedupKey = `${vuln.id}:${vuln?.package?.ecosystem ?? ''}:${vuln?.package?.name ?? ''}:${context.dependencyChain ?? ''}`;
            const currentId = String(vuln?.id || vuln?.package?.name || '').trim() || null;

            let impact;
            if (!context.reachable) {
                // 1단계 정적 필터에서 도달 불가(또는 소스 없음) 즉시 판정
                const staticStatus = context.staticStatus || 'not_affected';
                impact = {
                    status: staticStatus,
                    method: 'static',
                    affectedCount: 0,
                    needsReviewCount: 0,
                    dependencyChain: context.dependencyChain,
                    summary: context.reasonStatic,
                    evidence: [],
                    action: staticStatus === 'not_affected' ? null : '저장소 구성을 수동으로 확인하세요.'
                };
                counts.staticFiltered++;
                counts[impact.status]++;
            }
            else if (llmJudgmentCache.has(llmDedupKey)) {
                // 동일 CVE + 동일 패키지의 중복 버전 항목은 직전 LLM 판정을 재사용하여 추론 시간 절약
                const cachedImpact = llmJudgmentCache.get(llmDedupKey);
                impact = {
                    ...cachedImpact,
                    dependencyChain: context.dependencyChain
                };
                counts.llmAnalyzed++;
                counts[impact.status]++;
                log(
                    `[${uuid}] [${i + 1}/${vulnerabilities.length}] ${vuln.id} (${vuln.package?.name}@${vuln.package?.version}) ` +
                    `-> [동일 CVE·패키지 판정 재사용] ${impact.status} (영향:${impact.affectedCount}, 검토:${impact.needsReviewCount})`
                );
            }
            else if (llmCallsUsed >= maxLlmCalls) {
                const fallbackEvidence = context.snippets.slice(0, 1).map((s) => ({
                    file: s.file,
                    line: s.focalLine,
                    code: s.focalCode,
                    status: 'needs_review'
                }));
                impact = {
                    status: 'needs_review',
                    method: 'static',
                    affectedCount: 0,
                    needsReviewCount: fallbackEvidence.length,
                    dependencyChain: context.dependencyChain,
                    summary: `코드 내 관련 패키지 연결(${context.snippets.length}개 스니펫)이 확인되었으나 테스트 LLM 호출 한도(${maxLlmCalls}회) 설정으로 상세 추론을 건너뛰었습니다.`,
                    evidence: fallbackEvidence,
                    action: '전체 LLM 분석 모드로 재실행하거나 해당 호출부를 직접 검토하세요.'
                };
                counts.staticFiltered++;
                counts.needs_review++;
            }
            else {
                // 2단계 LLM 문맥 판정 (Gemini Flash 우선 / 한도 초과 시 로컬 Ollama 자동 폴백)
                llmCallsUsed++;
                const providerTag = llmSession.getActiveProvider() === 'gemini' ? 'Gemini' : 'Ollama';
                const expectedBatches = llmSession.estimateBatchCount(context.snippets);
                const scopeNote = context.truncatedSnippets > 0
                    ? `스니펫 ${context.snippets.length}/${context.totalMatchedSnippets}개 (키워드 우선) / ${expectedBatches}배치`
                    : `스니펫 ${context.snippets.length}개 / ${expectedBatches}배치`;
                log(
                    `[${uuid}] [LLM ${llmProcessed + 1}/${llmTotal}] ${vuln.id} (${vuln.package?.name}@${vuln.package?.version}, ${context.matchMode}) ` +
                    `-> [${providerTag} 추론 중... ${scopeNote}]`
                );

                await reportProgress({
                    agent_phase: 'verifying',
                    processed_vulns: llmProcessed,
                    total_vulns: llmTotal,
                    current_vuln_id: currentId,
                    percent: llmTotal > 0 ? Math.round((llmProcessed / llmTotal) * 100) : 100
                });

                try {
                    const judged = await llmSession.judge(vuln, context, {
                        onFallback: ({ reason, switchedPermanently }) => {
                            logError(
                                `[${uuid}] Gemini 오류로 로컬 Ollama 자동 폴백${switchedPermanently ? ' (남은 작업 유지)' : ''}: ${reason}`
                            );
                        },
                        onBatchProgress: async ({ batchIndex, totalBatches }) => {
                            if (totalBatches <= 1) return;
                            const pct = llmTotal > 0
                                ? Math.round(((llmProcessed + (batchIndex - 1) / totalBatches) / llmTotal) * 100)
                                : 100;
                            await reportProgress({
                                agent_phase: 'verifying',
                                processed_vulns: llmProcessed,
                                total_vulns: llmTotal,
                                current_vuln_id: currentId ? `${currentId} (${batchIndex}/${totalBatches})` : null,
                                percent: pct
                            });
                        }
                    });
                    impact = judged.impact;
                    llmJudgmentCache.set(llmDedupKey, impact);
                    counts.llmAnalyzed++;
                    counts[impact.status]++;
                    log(
                        `[${uuid}] [LLM ${llmProcessed + 1}/${llmTotal}] ${vuln.id} 완료 ` +
                        `-> [${judged.metrics.provider}:${judged.metrics.model}] ${impact.status} ` +
                        `(영향:${impact.affectedCount}, 검토:${impact.needsReviewCount}, ` +
                        `${judged.metrics.batchCount}배치, ${(judged.metrics.elapsedMs / 1000).toFixed(1)}s, ` +
                        `in:${judged.metrics.promptTokens}/out:${judged.metrics.outputTokens} tok)`
                    );
                }
                catch (llmErr) {
                    const errMsg = String(llmErr?.message ?? llmErr);
                    // 로컬 Ollama 서버 자체가 끊긴 경우만 전체 작업 실패 처리; 단건 타임아웃/응답 오류는 격리
                    if (/ECONNREFUSED/i.test(errMsg)) {
                        throw llmErr;
                    }
                    logError(`[${uuid}] [LLM ${llmProcessed + 1}/${llmTotal}] ${vuln.id} LLM 추론 오류 (검토 필요로 격리):`, errMsg);
                    const fallbackEvidence = context.snippets.slice(0, 1).map((s) => ({
                        file: s.file,
                        line: s.focalLine,
                        code: s.focalCode,
                        status: 'needs_review'
                    }));
                    impact = {
                        status: 'needs_review',
                        method: 'llm',
                        affectedCount: 0,
                        needsReviewCount: fallbackEvidence.length,
                        dependencyChain: context.dependencyChain,
                        summary: `코드 연결(${context.snippets.length}개 스니펫)이 확인되었으나 LLM 추론 중 일시 오류가 발생해 수동 검토로 분류되었습니다.`,
                        evidence: fallbackEvidence,
                        action: '해당 패키지의 호출부를 직접 검토하거나 패치 버전으로 업데이트하세요.'
                    };
                    counts.llmAnalyzed++;
                    counts.needs_review++;
                }

                llmProcessed += 1;
                await reportProgress({
                    agent_phase: 'verifying',
                    processed_vulns: llmProcessed,
                    total_vulns: llmTotal,
                    current_vuln_id: currentId,
                    percent: llmTotal > 0 ? Math.round((llmProcessed / llmTotal) * 100) : 100
                });
            }

            analyzedVulnerabilities[i] = {
                ...vuln,
                impact
            };
        }

        // 6. 임시 다운로드 소스코드 정리
        if (!options.keepDownload) {
            await deletePath(downloadPath);
        }

        await reportProgress({
            agent_phase: 'saving',
            processed_vulns: llmTotal,
            total_vulns: llmTotal,
            current_vuln_id: null,
            percent: 100
        });

        const totalElapsedSeconds = Number(((Date.now() - totalStart) / 1000).toFixed(1));
        const analyzedAtSec = Math.floor(Date.now() / 1000);
        const enrichedReport = {
            ...report,
            agentSummary: {
                analyzedAt: analyzedAtSec,
                elapsedSeconds: totalElapsedSeconds,
                model: llmSession.getSummaryModelName(),
                scannedSourceFiles: repoIndex.sourceFiles.length,
                counts
            },
            vulnerabilities: analyzedVulnerabilities
        };

        // 7-A. 워커 모드: DynamoDB AI 보고서 테이블 저장 + 상태 completed 전환
        if (persistToDynamo) {
            const dbSaveRes = await putAgentReportDynamo(uuid, enrichedReport);
            if (!dbSaveRes.result) {
                throw new Error(`AI 보고서 DynamoDB 저장 실패: ${dbSaveRes.data}`);
            }
            log(`[${uuid}] AI 보고서 DynamoDB 저장 완료 (${dbSaveRes.data})`);

            await reportProgress({
                agent_phase: 'completed',
                processed_vulns: llmTotal,
                total_vulns: llmTotal,
                current_vuln_id: null,
                percent: 100,
                error_message: null,
                completed_at: analyzedAtSec
            });
        }

        // 7-B. 로컬 테스트 모드(또는 saveLocal=true): 로컬 JSON 파일 저장
        if (saveLocal) {
            const saveRes = await saveJson(enrichedReport, resultPath);
            if (!saveRes.result) {
                throw new Error(`분석 결과 로컬 저장 실패: ${saveRes.data}`);
            }
            log(`[${uuid}] 로컬 결과 저장 완료 -> ${path.resolve(resultPath)}`);
        }

        log(`[${uuid}] Agent 영향도 분석 완료! (${totalElapsedSeconds}s)`);

        return {
            result: true,
            data: {
                sandboxUuid: uuid,
                githubUrl,
                resultPath: saveLocal ? path.resolve(resultPath) : null,
                agentSummary: enrichedReport.agentSummary,
                vulnerabilities: analyzedVulnerabilities
            }
        };
    }
    catch (error) {
        logError(`[${uuid}] Agent 실행 오류:`, error.message);
        if (!options.keepDownload) {
            await deletePath(downloadPath);
        }
        await reportProgress({
            agent_phase: 'failed',
            processed_vulns: llmProcessed,
            total_vulns: llmTotal,
            current_vuln_id: null,
            error_message: String(error?.message || 'AI 검증 처리 중 오류가 발생했습니다.').slice(0, 500)
        });
        return {
            result: false,
            data: error.message
        };
    }
}
