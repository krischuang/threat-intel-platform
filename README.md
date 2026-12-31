# threat-intel-platform

A small, complete security-event correlation platform: a GraphQL API for
reporting security events (failed logins, WAF blocks, IDS alerts) and
querying the incidents a deterministic rule engine raises from them, with
real OIDC authentication, role-based access control, DynamoDB storage,
and Terraform for an AWS deployment target.

It runs entirely on a laptop — clone it, run two scripts. No AWS account,
no cost.

## Why this exists

A security platform that can't tell an analyst from an admin isn't one —
anyone with a valid token could close out an incident a real admin should
have reviewed first. This project authenticates every GraphQL request
against a real identity provider and enforces two roles end to end:
`analyst` can report events and read incidents, only `admin` can
acknowledge one. There is no unauthenticated query path, including
introspection.

## Architecture

```mermaid
flowchart LR
    Client -->|Bearer JWT, GraphQL| API[threat-intel-platform\nExpress + graphql-yoga]
    Keycloak[(Keycloak\nreal OIDC issuer)] -.->|JWKS + token endpoint| Client
    API -->|verify signature/iss/aud/exp| Keycloak
    API -->|evaluate rules| Correlation[src/correlation]
    API -->|read/write| DDB[(DynamoDB\nsecurity_events, incidents)]
```

## What is demonstrated, and where

| Capability | Where |
|---|---|
| GraphQL | `src/graphql/schema.graphql`, `src/graphql/resolvers.ts` — queries, mutations, no unauthenticated path |
| Real OIDC verification | `src/auth/auth.ts` — signature (via Keycloak JWKS), issuer, audience, expiry |
| RBAC | `src/graphql/resolvers.ts` — `analyst` vs `admin` realm roles, enforced per-resolver |
| DynamoDB | `src/db/db.ts` — two tables, GSIs for the access patterns the correlation rules need |
| Terraform for AWS | `terraform/` — DynamoDB (KMS-encrypted) + App Runner + scoped IAM; `validate`d, not applied |
| Deterministic correlation rules | `src/correlation/correlation.ts` — brute force + known-malicious-IP, no ML |
| SAST in CI | `.github/workflows/ci.yml` — Semgrep + gitleaks, run locally before every commit too |
| Unit testing | `src/**/*.test.ts` — correlation rules and JWT verification edge cases, no network/infra |
| Integration testing | `test/integration/` — real tokens, real RBAC, real rule-firing against the live stack |

## Tech stack

| Layer | Technology |
|---|---|
| Language | TypeScript (Node 22), Express, `graphql-yoga` |
| Identity | Keycloak 25 (OIDC/OAuth2), `jose` for verification |
| Database | DynamoDB (DynamoDB Local for dev, real AWS DynamoDB via Terraform) |
| IaC (target: AWS) | Terraform, `aws` provider — App Runner, DynamoDB, KMS, IAM |
| CI | GitHub Actions, Trivy, Semgrep, gitleaks |

## Repository structure

```
src/
  server.ts           Express + graphql-yoga wiring
  auth/auth.ts         JWT verification (pure-ish: key resolver is injectable for tests)
  graphql/
    schema.graphql     GraphQL SDL
    context.ts         Per-request auth: no valid bearer token, no context
    resolvers.ts        RBAC checks + correlation + DynamoDB calls
  correlation/         Deterministic rule engine (no DB, no GraphQL — pure logic, unit-tested)
  db/db.ts             DynamoDB access
keycloak/              Realm export: analyst-service / admin-service clients,
                       pre-assigned realm roles, an audience protocol mapper
terraform/              DynamoDB (KMS-encrypted) / App Runner / scoped IAM
test/integration/      Full-stack test against a real running stack
scripts/
  setup / verify / demo / teardown
  create-tables.mjs    Creates the DynamoDB Local tables (same shape as terraform/dynamodb.tf)
```

## Running it yourself

Prerequisites: Docker, Node 22+, [Terraform](https://developer.hashicorp.com/terraform/install).

```bash
scripts/setup.sh    # starts DynamoDB Local + Keycloak (realm pre-imported),
                     # creates tables, builds and starts the app
scripts/demo.sh      # fetches real tokens for both roles, reports events,
                      # shows a brute-force/known-IP incident get raised,
                      # shows RBAC deny-then-allow on acknowledgeIncident
scripts/verify.sh    # read-only health check
scripts/teardown.sh  # docker compose down -v
```

### What a real run looks like

```
==> Analyst reports an event from a known-malicious test IP (expect a critical incident)
{"data":{"reportEvent":{"event":{"id":"f85e2444-..."},"incident":{"id":"53d52a60-...","severity":"critical","triggeredRules":["known_malicious_source"]}}}}
==> Analyst attempts to acknowledge the incident (expect a FORBIDDEN error)
{"errors":[{"message":"requires one of roles [admin]","extensions":{"code":"FORBIDDEN"}}],"data":{"acknowledgeIncident":null}}
==> Admin acknowledges the incident (expect status ACKNOWLEDGED)
{"data":{"acknowledgeIncident":{"id":"53d52a60-...","status":"acknowledged"}}}
```

`203.0.113.0/24` is RFC 5737 TEST-NET-3 — reserved for documentation, never
a real routable address, so the "known-malicious IP" example doesn't point
at anyone's real infrastructure.

## Testing

```bash
npm test                  # unit, no infra required
npm run test:integration   # requires scripts/setup.sh first
```

`src/correlation/correlation.test.ts` covers each rule individually
(brute force at exactly the 5th attempt, not the 4th; inside vs. outside
the 5-minute window; known-malicious regardless of event type) and in
combination (both rules firing escalates to `critical`, not just `high`).
`src/auth/auth.test.ts` generates its own RSA keypair and verifies a
locally-signed token via `jose`'s `createLocalJWKSet` — no network call,
no running Keycloak — covering expired, wrong-audience, wrong-issuer, and
wrong-signing-key cases individually. The integration suite in
`test/integration/` runs the same brute-force sequence against the real
GraphQL API backed by real DynamoDB Local, including an unauthenticated
request actually getting rejected.

## Terraform / AWS

```bash
cd terraform
terraform init
terraform validate
```

Provisions, for a real AWS account: two DynamoDB tables
(`security_events`, `incidents`) encrypted with a customer-managed KMS
key, an App Runner service running the container, and an IAM role scoped
to exactly those two tables' `GetItem`/`PutItem`/`Query` actions (plus
`kms:Decrypt`/`GenerateDataKey` on the one key) — not a wildcard grant.
`terraform validate` passes with no AWS credentials; this repository has
never run `terraform apply` against a real account.

This is deliberately a different AWS shape than the companion
`fin-ledger-stream` project (SNS/SQS messaging, no managed compute
resource in Terraform at all): here Terraform provisions the compute
(App Runner) and a NoSQL store (DynamoDB) instead of containers talking
to a message bus. Locally, DynamoDB Local stands in for DynamoDB (the two
tables created by `scripts/create-tables.mjs` have the identical key
schema and GSIs as `terraform/dynamodb.tf`, minus KMS encryption, which
DynamoDB Local doesn't support) — App Runner has no local emulator, so
unlike `fin-ledger-stream`'s LocalStack-backed SNS/SQS, the compute side
of this Terraform module is validate-only, the same way the Azure and GCP
modules in the companion `clinical-interop-gateway` and
`structural-sensor-mesh` projects are.

## Security decisions

- **No unauthenticated GraphQL path, including introspection.**
  `src/graphql/context.ts` throws before the resolver layer sees the
  request if there's no valid bearer token.
- **RBAC checked per-resolver, not per-field after the fact.**
  `requireRole` in `resolvers.ts` runs before any DynamoDB read/write —
  `acknowledgeIncident` fails fast for a non-admin token rather than
  computing anything first.
- **IAM scoped to two tables and one key, not a wildcard.** See
  `terraform/apprunner.tf`'s `apprunner_data_access` policy document —
  `dynamodb:GetItem`/`PutItem`/`Query` on exactly
  `security_events`/`incidents` (and their GSIs), `kms:Decrypt`/
  `GenerateDataKey` on exactly the one KMS key those tables use.
- **Customer-managed KMS key, checked by Trivy.** Both DynamoDB tables
  use `aws_kms_key.data` rather than the AWS-owned default key.
- **SAST runs locally, not just in CI.** Semgrep and gitleaks were run
  against this repo before every commit while building it (`semgrep
  --config auto src/`, `gitleaks detect --no-git`), not wired up once at
  the end and left unverified.
- **The Keycloak client secrets in `keycloak/realm-export.json` are
  throwaway**, the same as in the companion `clinical-interop-gateway`
  and `fin-ledger-stream` projects — Keycloak runs in ephemeral dev mode,
  destroyed on `scripts/teardown.sh`.

## Limitations and trade-offs

- **Terraform has never been applied against a real AWS account.**
  `validate`/`fmt` are clean for the whole module; the App Runner/IAM
  resources specifically have no local emulator to apply against at all
  (see "Terraform / AWS" above).
- **Correlation rules are global, not per-tenant.** A real platform
  monitoring multiple organisations needs per-tenant thresholds and a
  per-tenant known-bad-IP list; this project uses one fixed rule set.
- **No pagination on `incidents`.** `limit` caps the result but there's
  no cursor — fine for a demo, not for a real incident volume.
- **GraphQL errors return HTTP 200**, per the GraphQL spec's convention
  of putting errors in the response body rather than the status code —
  `FORBIDDEN`/`NOT_FOUND` are in `extensions.code`, not the HTTP status,
  which is correct per-spec but worth knowing if you're probing this API
  with a tool that only checks HTTP status.

## License

MIT — see [LICENSE](LICENSE).
