import dotenv from 'dotenv';
import { runAgent } from './src/app.js';
import { checkLlmReady } from './src/analyzer/llmRouter.js';
import { readQueuedAgentJobs } from './src/utils/agentDynamo.js';

dotenv.config({ quiet: true });

// DynamoDB 폴링 주기 및 동시 실행 작업 수 (Ollama GPU/VRAM 보호를 위해 기본 1건 순차 처리)
const POLL_INTERVAL_MS = Number(process.env.POLL_INTERVAL_MS) || 5000;
const MAX_CONCURRENT_JOBS = Number(process.env.MAX_CONCURRENT_JOBS) || 1;
const ENABLE_LOG = String(process.env.ENABLE_LOG ?? 'true').toLowerCase() === 'true';

const log = (...args) => { if (ENABLE_LOG) console.log(...args); };
const logError = (...args) => { if (ENABLE_LOG) console.error(...args); };

// 현재 실행 중인 작업(sandbox_uuid) 중복 실행 방지용 Set
const activeJobs = new Set();

async function pollQueuedJobs() {
    try {
        const availableSlots = MAX_CONCURRENT_JOBS - activeJobs.size;
        if (availableSlots <= 0) {
            return;
        }

        const dynamoResult = await readQueuedAgentJobs();
        if (!dynamoResult.result) {
            logError('[agent-server] DynamoDB 조회 실패:', dynamoResult.data);
            return;
        }

        const pendingItems = (dynamoResult.data ?? [])
            .filter((item) => item?.sandbox_uuid && !activeJobs.has(item.sandbox_uuid))
            .slice(0, availableSlots);

        if (pendingItems.length === 0) {
            return;
        }

        log(
            `\n[agent-server] AI 검증 대기 작업 ${pendingItems.length}건 실행 시작 ` +
            `(현재 실행 중: ${activeJobs.size}/${MAX_CONCURRENT_JOBS})`
        );

        for (const item of pendingItems) {
            const uuid = item.sandbox_uuid;
            activeJobs.add(uuid);

            runAgent(uuid, {
                persistToDynamo: true,
                saveLocal: false
            }).finally(() => {
                activeJobs.delete(uuid);
            });
        }
    }
    catch (error) {
        logError('[agent-server] 폴링 루프 에러:', error.message);
    }
}

log('====================================================');
log(' AutoSCA AI Agent Worker Server 시작');
log(` DynamoDB 폴링 주기: ${POLL_INTERVAL_MS / 1000}초 | 최대 동시 작업 수: ${MAX_CONCURRENT_JOBS}건`);
log('====================================================');

const llmCheck = await checkLlmReady();
if (llmCheck.result) {
    log(`[agent-server] LLM 연결 정상: ${llmCheck.data.label}`);
} else {
    logError('[agent-server] 초기 LLM 연결 경고 (작업 실행 시 재확인 예정):', llmCheck.data);
}

await pollQueuedJobs();
setInterval(pollQueuedJobs, POLL_INTERVAL_MS);
