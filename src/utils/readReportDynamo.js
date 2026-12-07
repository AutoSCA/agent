import { DynamoDBClient } from '@aws-sdk/client-dynamodb';
import { DynamoDBDocumentClient, GetCommand } from '@aws-sdk/lib-dynamodb';
import dotenv from 'dotenv';
import path from 'path';
import { fileURLToPath } from 'url';
import zlib from 'zlib';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

dotenv.config({ path: path.resolve(__dirname, '../../.env'), quiet: true });

// gzip 압축 저장된 Binary 보고서를 원본 JSON 객체로 복원
function decodeReport(raw) {
    if (raw instanceof Uint8Array || Buffer.isBuffer(raw)) {
        const buf = Buffer.isBuffer(raw) ? raw : Buffer.from(raw);
        return JSON.parse(zlib.gunzipSync(buf).toString('utf8'));
    }
    if (typeof raw === 'string') {
        return JSON.parse(raw);
    }
    return raw;
}

// DynamoDB(gachon-p-project-sca-report)에서 정규화 보고서 JSON 다운로드 및 압축 해제 (읽기 전용)
export async function readReportDynamo(sandboxUuid) {
    try {
        const uuid = String(sandboxUuid ?? '').trim();
        if (!uuid) {
            throw new Error('조회할 sandbox_uuid 값이 비어있습니다.');
        }

        const accessKeyId = process.env.AWS_ACCESS_KEY_ID?.trim();
        const secretAccessKey = process.env.AWS_SECRET_ACCESS_KEY?.trim();
        const region = process.env.AWS_REGION?.trim() || 'ap-northeast-2';
        const tableName = process.env.DYNAMO_DB_TABLE_REPORT?.trim() || 'gachon-p-project-sca-report';

        if (!accessKeyId || !secretAccessKey || !region) {
            throw new Error('AWS DynamoDB 환경변수(AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY, AWS_REGION)가 설정되지 않았습니다.');
        }

        const client = new DynamoDBClient({
            region,
            credentials: { accessKeyId, secretAccessKey }
        });
        const docClient = DynamoDBDocumentClient.from(client);

        const response = await docClient.send(new GetCommand({
            TableName: tableName,
            Key: { sandbox_uuid: uuid }
        }));

        const item = response.Item;
        if (!item || item.report === undefined) {
            throw new Error(`해당 sandbox_uuid(${uuid})의 보고서 데이터를 찾을 수 없습니다.`);
        }

        const reportJson = decodeReport(item.report);

        return {
            result: true,
            data: reportJson
        };
    }
    catch (error) {
        return {
            result: false,
            data: error.message
        };
    }
}
