import { DynamoDBClient } from '@aws-sdk/client-dynamodb';
import { DynamoDBDocumentClient, PutCommand, ScanCommand, UpdateCommand } from '@aws-sdk/lib-dynamodb';
import dotenv from 'dotenv';
import path from 'path';
import { fileURLToPath } from 'url';
import zlib from 'zlib';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

dotenv.config({ path: path.resolve(__dirname, '../../.env'), quiet: true });

const MAX_GZIP_BYTES = 385 * 1024;

let cachedDocClient = null;

function getDocClient() {
    if (cachedDocClient) return cachedDocClient;

    const accessKeyId = process.env.AWS_ACCESS_KEY_ID?.trim();
    const secretAccessKey = process.env.AWS_SECRET_ACCESS_KEY?.trim();
    const region = process.env.AWS_REGION?.trim() || 'ap-northeast-2';

    const config = { region };
    if (accessKeyId && secretAccessKey) {
        config.credentials = { accessKeyId, secretAccessKey };
    }

    cachedDocClient = DynamoDBDocumentClient.from(new DynamoDBClient(config));
    return cachedDocClient;
}

function getAgentTableName() {
    return process.env.DYNAMO_DB_TABLE_AGENT?.trim() || 'gachon-p-project-sca-agent';
}

function getAgentReportTableName() {
    return process.env.DYNAMO_DB_TABLE_AGENT_REPORT?.trim() || 'gachon-p-project-sca-agent-report';
}

function gzipJson(obj) {
    return zlib.gzipSync(Buffer.from(JSON.stringify(obj), 'utf8'), { level: 9 });
}

function cleanDescriptionBloat(desc) {
    if (typeof desc !== 'string') return desc;
    return desc
        .replace(/<details[\s\S]*?(?:<\/details>|$)/gi, '')
        .replace(/<!--[\s\S]*?-->/g, '')
        .replace(/<img[^>]*>/gi, '')
        .replace(/!\[[^\]]*\]\([^)]*\)/g, '')
        .replace(/\r\n/g, '\n')
        .replace(/\n{3,}/g, '\n\n')
        .trim();
}

function truncateCleanly(desc, maxLen) {
    if (typeof desc !== 'string' || desc.length <= maxLen) return desc;
    const sliced = desc.slice(0, maxLen);
    const lastSpace = Math.max(sliced.lastIndexOf('\n'), sliced.lastIndexOf(' '));
    const cut = lastSpace > maxLen * 0.75 ? sliced.slice(0, lastSpace) : sliced;
    return `${cut.trimEnd()}...`;
}

function compressAgentReport(reportData) {
    let compressed = gzipJson(reportData);
    if (compressed.byteLength <= MAX_GZIP_BYTES) {
        return compressed;
    }

    const cleaned = {
        ...reportData,
        vulnerabilities: (reportData?.vulnerabilities ?? []).map((v) => ({
            ...v,
            description: cleanDescriptionBloat(v.description),
            references: Array.isArray(v.references) ? v.references.slice(0, 5) : v.references
        }))
    };
    compressed = gzipJson(cleaned);
    if (compressed.byteLength <= MAX_GZIP_BYTES) {
        return compressed;
    }

    const tiers = [
        { maxDesc: 2000, maxRefs: 5 },
        { maxDesc: 1000, maxRefs: 5 },
        { maxDesc: 500, maxRefs: 4 },
        { maxDesc: 260, maxRefs: 3 }
    ];
    let latest = cleaned;
    for (const { maxDesc, maxRefs } of tiers) {
        latest = {
            ...cleaned,
            vulnerabilities: cleaned.vulnerabilities.map((v) => ({
                ...v,
                description: truncateCleanly(v.description, maxDesc),
                references: Array.isArray(v.references) ? v.references.slice(0, maxRefs) : v.references
            }))
        };
        compressed = gzipJson(latest);
        if (compressed.byteLength <= MAX_GZIP_BYTES) {
            return compressed;
        }
    }

    const minimal = {
        ...latest,
        vulnerabilities: latest.vulnerabilities.map(({ description, references, ...rest }) => rest)
    };
    return gzipJson(minimal);
}

// gachon-p-project-sca-agent 테이블에서 대기(agent_phase = 'queued') 작업 목록을 FIFO 순으로 조회
export async function readQueuedAgentJobs() {
    try {
        const docClient = getDocClient();
        const tableName = getAgentTableName();
        const queued = [];
        let lastEvaluatedKey;

        do {
            const response = await docClient.send(new ScanCommand({
                TableName: tableName,
                FilterExpression: 'agent_phase = :queued',
                ExpressionAttributeValues: {
                    ':queued': 'queued'
                },
                ExclusiveStartKey: lastEvaluatedKey
            }));

            if (Array.isArray(response.Items)) {
                for (const item of response.Items) {
                    if (item.sandbox_uuid) {
                        queued.push(item);
                    }
                }
            }
            lastEvaluatedKey = response.LastEvaluatedKey;
        } while (lastEvaluatedKey);

        queued.sort((a, b) => Number(a.created_at ?? 0) - Number(b.created_at ?? 0));
        return { result: true, data: queued };
    }
    catch (error) {
        return { result: false, data: error.message };
    }
}

// gachon-p-project-sca-agent 테이블의 실시간 진행 상태 갱신
export async function updateAgentProgress(sandboxUuid, fields) {
    try {
        const uuidStr = String(sandboxUuid ?? '').trim();
        if (!uuidStr) {
            throw new Error('sandbox_uuid 값이 비어있습니다.');
        }

        const entries = Object.entries(fields).filter(([, v]) => v !== undefined);
        if (entries.length === 0) {
            return { result: true };
        }

        const names = {};
        const values = {};
        const clauses = [];

        entries.forEach(([key, val], idx) => {
            const nameKey = `#f${idx}`;
            const valKey = `:v${idx}`;
            names[nameKey] = key;
            values[valKey] = val;
            clauses.push(`${nameKey} = ${valKey}`);
        });

        await getDocClient().send(new UpdateCommand({
            TableName: getAgentTableName(),
            Key: { sandbox_uuid: uuidStr },
            UpdateExpression: `SET ${clauses.join(', ')}`,
            ExpressionAttributeNames: names,
            ExpressionAttributeValues: values
        }));

        return { result: true };
    }
    catch (error) {
        return { result: false, data: error.message };
    }
}

// AI 검증 완료 보고서 JSON을 gzip 압축해 gachon-p-project-sca-agent-report 테이블에 저장
export async function putAgentReportDynamo(sandboxUuid, reportData) {
    try {
        const uuidStr = String(sandboxUuid ?? '').trim();
        if (!uuidStr) {
            throw new Error('저장할 대상의 sandbox_uuid 값이 비어있습니다.');
        }
        if (!reportData || typeof reportData !== 'object') {
            throw new Error('DynamoDB 에 저장할 AI 보고서 JSON 데이터가 올바르지 않습니다.');
        }

        const tableName = getAgentReportTableName();
        const compressedReport = compressAgentReport(reportData);

        await getDocClient().send(new PutCommand({
            TableName: tableName,
            Item: {
                sandbox_uuid: uuidStr,
                report: compressedReport
            }
        }));

        return {
            result: true,
            data: `${tableName}/${uuidStr} (${(compressedReport.byteLength / 1024).toFixed(1)}KB gzip)`
        };
    }
    catch (error) {
        return { result: false, data: error.message };
    }
}
