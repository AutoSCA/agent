import { DynamoDBClient } from '@aws-sdk/client-dynamodb';
import { DynamoDBDocumentClient, GetCommand, ScanCommand } from '@aws-sdk/lib-dynamodb';
import dotenv from 'dotenv';
import path from 'path';
import { fileURLToPath } from 'url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

dotenv.config({ path: path.resolve(__dirname, '../../.env'), quiet: true });

function createDocClient() {
    const accessKeyId = process.env.AWS_ACCESS_KEY_ID?.trim();
    const secretAccessKey = process.env.AWS_SECRET_ACCESS_KEY?.trim();
    const region = process.env.AWS_REGION?.trim() || 'ap-northeast-2';
    const tableName = process.env.DYNAMO_DB_TABLE_SANDBOX?.trim() || 'gachon-p-project-sca-sandbox';

    if (!accessKeyId || !secretAccessKey || !region || !tableName) {
        throw new Error('AWS DynamoDB 환경변수(AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY, AWS_REGION, DYNAMO_DB_TABLE_SANDBOX)가 설정되지 않았습니다.');
    }

    const client = new DynamoDBClient({
        region,
        credentials: { accessKeyId, secretAccessKey }
    });

    return {
        docClient: DynamoDBDocumentClient.from(client),
        tableName
    };
}

// 특정 sandbox_uuid 의 샌드박스 메타데이터 단건 조회 (읽기 전용)
export async function readSandboxById(sandboxUuid) {
    try {
        const uuid = String(sandboxUuid ?? '').trim();
        if (!uuid) {
            throw new Error('조회할 sandbox_uuid 값이 비어있습니다.');
        }

        const { docClient, tableName } = createDocClient();
        const response = await docClient.send(new GetCommand({
            TableName: tableName,
            Key: { sandbox_uuid: uuid }
        }));

        if (!response.Item) {
            throw new Error(`해당 sandbox_uuid(${uuid}) 항목을 찾을 수 없습니다.`);
        }

        return {
            result: true,
            data: response.Item
        };
    }
    catch (error) {
        return {
            result: false,
            data: error.message
        };
    }
}

// 지정한 sandbox_status(기본값 7 = 완료) 목록 조회 (읽기 전용)
export async function readDynamo(status = 7, all = true) {
    try {
        const { docClient, tableName } = createDocClient();
        const response = await docClient.send(new ScanCommand({
            TableName: tableName,
            FilterExpression: 'sandbox_status = :statusStr OR sandbox_status = :statusNum',
            ExpressionAttributeValues: {
                ':statusStr': String(status),
                ':statusNum': Number(status)
            }
        }));

        const items = (response.Items ?? []).sort(
            (a, b) => Number(b.completed_at ?? b.created_at ?? 0) - Number(a.completed_at ?? a.created_at ?? 0)
        );

        return {
            result: true,
            data: all ? items : (items[0] ?? null)
        };
    }
    catch (error) {
        return {
            result: false,
            data: error.message
        };
    }
}
