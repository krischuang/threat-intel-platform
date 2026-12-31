/**
 * Exercises the full stack against real, running Keycloak + DynamoDB
 * Local + app containers (scripts/setup.sh). Run with
 * `npm run test:integration`, separate from the default `npm test`.
 */
import { beforeAll, describe, expect, it } from "vitest";

const TOKEN_URL = "http://localhost:8081/realms/threat-intel/protocol/openid-connect/token";
const GRAPHQL_URL = "http://localhost:8000/graphql";

async function getToken(clientId: string, clientSecret: string): Promise<string> {
  const res = await fetch(TOKEN_URL, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ grant_type: "client_credentials", client_id: clientId, client_secret: clientSecret }),
  });
  if (!res.ok) throw new Error(`token request failed: ${res.status}`);
  const body = (await res.json()) as { access_token: string };
  return body.access_token;
}

async function gql(token: string, query: string, variables: Record<string, unknown> = {}) {
  const res = await fetch(GRAPHQL_URL, {
    method: "POST",
    headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
    body: JSON.stringify({ query, variables }),
  });
  return res.json() as Promise<{ data?: any; errors?: Array<{ message: string; extensions?: any }> }>;
}

let analystToken: string;
let adminToken: string;

beforeAll(async () => {
  analystToken = await getToken("analyst-service", "analyst-service-secret");
  adminToken = await getToken("admin-service", "admin-service-secret");
});

describe("threat-intel-platform integration", () => {
  it("rejects a request with no bearer token", async () => {
    const res = await fetch(GRAPHQL_URL, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ query: "{ incidents { id } }" }),
    });
    const body = (await res.json()) as { errors?: unknown[] };
    expect(body.errors).toBeDefined();
  });

  it("does not raise an incident for an ordinary event", async () => {
    const result = await gql(
      analystToken,
      `mutation { reportEvent(type: FAILED_LOGIN, sourceIp: "198.51.100.77", target: "ssh") { incident { id } } }`,
    );
    expect(result.data.reportEvent.incident).toBeNull();
  });

  it("raises a critical incident for a known-malicious source IP", async () => {
    const result = await gql(
      analystToken,
      `mutation { reportEvent(type: WAF_BLOCK, sourceIp: "203.0.113.99", target: "public-api") { incident { severity triggeredRules } } }`,
    );
    expect(result.data.reportEvent.incident.severity).toBe("critical");
    expect(result.data.reportEvent.incident.triggeredRules).toContain("known_malicious_source");
  });

  it("raises a brute-force incident on the 5th failed login from the same IP within the window", async () => {
    const ip = `192.0.2.${Math.floor(Math.random() * 250) + 1}`; // TEST-NET-1, randomised to isolate this test's history
    let lastIncident = null;
    for (let i = 0; i < 5; i++) {
      const result = await gql(
        analystToken,
        `mutation { reportEvent(type: FAILED_LOGIN, sourceIp: "${ip}", target: "ssh") { incident { triggeredRules } } }`,
      );
      lastIncident = result.data.reportEvent.incident;
    }
    expect(lastIncident?.triggeredRules).toContain("brute_force_attempt");
  });

  it("lets an analyst report events but not acknowledge incidents", async () => {
    const reportResult = await gql(
      analystToken,
      `mutation { reportEvent(type: WAF_BLOCK, sourceIp: "203.0.113.5", target: "x") { incident { id } } }`,
    );
    const incidentId = reportResult.data.reportEvent.incident.id;

    const ackResult = await gql(analystToken, `mutation { acknowledgeIncident(id: "${incidentId}") { status } }`);
    expect(ackResult.errors?.[0]?.extensions?.code).toBe("FORBIDDEN");

    const adminAckResult = await gql(adminToken, `mutation { acknowledgeIncident(id: "${incidentId}") { status } }`);
    expect(adminAckResult.data.acknowledgeIncident.status).toBe("acknowledged");
  });
});
