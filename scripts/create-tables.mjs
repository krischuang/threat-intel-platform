// Creates the security_events and incidents tables against DynamoDB
// Local. Mirrors the schema in terraform/dynamodb.tf (minus KMS
// encryption, which DynamoDB Local doesn't support) — same keys, same
// GSIs, so the app code talks to an identically-shaped table in dev
// and in the Terraform-described AWS deployment.
import { CreateTableCommand, DynamoDBClient, ResourceInUseException } from "@aws-sdk/client-dynamodb";

const client = new DynamoDBClient({
  region: "us-east-1",
  endpoint: process.env.AWS_ENDPOINT_URL ?? "http://localhost:8000",
  credentials: { accessKeyId: "test", secretAccessKey: "test" },
});

async function createIfMissing(input) {
  try {
    await client.send(new CreateTableCommand(input));
    console.log(`created table ${input.TableName}`);
  } catch (err) {
    if (err instanceof ResourceInUseException) {
      console.log(`table ${input.TableName} already exists`);
      return;
    }
    throw err;
  }
}

await createIfMissing({
  TableName: process.env.EVENTS_TABLE ?? "security_events",
  BillingMode: "PAY_PER_REQUEST",
  AttributeDefinitions: [
    { AttributeName: "id", AttributeType: "S" },
    { AttributeName: "sourceIp", AttributeType: "S" },
    { AttributeName: "occurredAt", AttributeType: "S" },
  ],
  KeySchema: [{ AttributeName: "id", KeyType: "HASH" }],
  GlobalSecondaryIndexes: [
    {
      IndexName: "sourceIpIndex",
      KeySchema: [
        { AttributeName: "sourceIp", KeyType: "HASH" },
        { AttributeName: "occurredAt", KeyType: "RANGE" },
      ],
      Projection: { ProjectionType: "ALL" },
    },
  ],
});

await createIfMissing({
  TableName: process.env.INCIDENTS_TABLE ?? "incidents",
  BillingMode: "PAY_PER_REQUEST",
  AttributeDefinitions: [
    { AttributeName: "id", AttributeType: "S" },
    { AttributeName: "partition", AttributeType: "S" },
    { AttributeName: "createdAt", AttributeType: "S" },
  ],
  KeySchema: [{ AttributeName: "id", KeyType: "HASH" }],
  GlobalSecondaryIndexes: [
    {
      IndexName: "createdAtIndex",
      KeySchema: [
        { AttributeName: "partition", KeyType: "HASH" },
        { AttributeName: "createdAt", KeyType: "RANGE" },
      ],
      Projection: { ProjectionType: "ALL" },
    },
  ],
});
