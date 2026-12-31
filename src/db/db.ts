import { DynamoDBClient } from "@aws-sdk/client-dynamodb";
import {
  DynamoDBDocumentClient,
  GetCommand,
  PutCommand,
  QueryCommand,
} from "@aws-sdk/lib-dynamodb";
import type { EventType, SecurityEvent } from "../correlation/correlation.js";

const EVENTS_TABLE = process.env.EVENTS_TABLE ?? "security_events";
const INCIDENTS_TABLE = process.env.INCIDENTS_TABLE ?? "incidents";

// DynamoDB has no single partition holding "all incidents"; this
// constant partition key is the simplest way to list incidents sorted
// by time at this demo's scale, via the createdAtIndex GSI.
const INCIDENTS_PARTITION = "ALL";

const client = DynamoDBDocumentClient.from(
  new DynamoDBClient({
    region: process.env.AWS_REGION ?? "us-east-1",
    endpoint: process.env.AWS_ENDPOINT_URL,
  }),
);

export interface IncidentRecord {
  id: string;
  partition: string;
  eventId: string;
  sourceIp: string;
  triggeredRules: string[];
  severity: string;
  status: "open" | "acknowledged";
  createdAt: string;
}

export async function putEvent(event: SecurityEvent): Promise<void> {
  await client.send(
    new PutCommand({
      TableName: EVENTS_TABLE,
      Item: {
        id: event.id,
        type: event.type,
        sourceIp: event.sourceIp,
        target: event.target,
        occurredAt: event.occurredAt.toISOString(),
      },
    }),
  );
}

export async function getEvent(id: string): Promise<SecurityEvent | null> {
  const res = await client.send(new GetCommand({ TableName: EVENTS_TABLE, Key: { id } }));
  if (!res.Item) return null;
  return toSecurityEvent(res.Item);
}

/** Queries the sourceIpIndex GSI for failed_login events from sourceIp
 * recorded within the lookback window — the history correlate() needs
 * for the brute-force rule. */
export async function recentFailedLoginsForIp(sourceIp: string, sinceIso: string): Promise<SecurityEvent[]> {
  const res = await client.send(
    new QueryCommand({
      TableName: EVENTS_TABLE,
      IndexName: "sourceIpIndex",
      KeyConditionExpression: "sourceIp = :ip AND occurredAt >= :since",
      FilterExpression: "#type = :type",
      ExpressionAttributeNames: { "#type": "type" },
      ExpressionAttributeValues: { ":ip": sourceIp, ":since": sinceIso, ":type": "failed_login" },
    }),
  );
  return (res.Items ?? []).map(toSecurityEvent);
}

export async function putIncident(incident: Omit<IncidentRecord, "partition">): Promise<void> {
  await client.send(
    new PutCommand({
      TableName: INCIDENTS_TABLE,
      Item: { ...incident, partition: INCIDENTS_PARTITION },
    }),
  );
}

export async function getIncident(id: string): Promise<IncidentRecord | null> {
  const res = await client.send(new GetCommand({ TableName: INCIDENTS_TABLE, Key: { id } }));
  return (res.Item as IncidentRecord | undefined) ?? null;
}

export async function acknowledgeIncident(id: string): Promise<IncidentRecord | null> {
  const existing = await getIncident(id);
  if (!existing) return null;
  const updated: IncidentRecord = { ...existing, status: "acknowledged" };
  await client.send(new PutCommand({ TableName: INCIDENTS_TABLE, Item: updated }));
  return updated;
}

export async function listIncidents(limit = 50): Promise<IncidentRecord[]> {
  const res = await client.send(
    new QueryCommand({
      TableName: INCIDENTS_TABLE,
      IndexName: "createdAtIndex",
      KeyConditionExpression: "#p = :p",
      ExpressionAttributeNames: { "#p": "partition" },
      ExpressionAttributeValues: { ":p": INCIDENTS_PARTITION },
      ScanIndexForward: false,
      Limit: limit,
    }),
  );
  return (res.Items ?? []) as IncidentRecord[];
}

function toSecurityEvent(item: Record<string, unknown>): SecurityEvent {
  return {
    id: item.id as string,
    type: item.type as EventType,
    sourceIp: item.sourceIp as string,
    target: item.target as string,
    occurredAt: new Date(item.occurredAt as string),
  };
}
