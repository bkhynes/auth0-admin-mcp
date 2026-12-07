# Auth0 Admin MCP remote backlog

Baseline: 745fd679821bf23213c6a0a6b283d39c1fcca605. Remote entry point: api/mcp.js. Separate from upstream CLI.

- [x] Recursive schema validation and protected resource inventory gate (d18698ac).
- [x] Action version list/get and deploy/rollback route implementation (d18698ac); API compatibility pending.
- [x] Add behavioral regression cases (f630340a); execution pending.
- [ ] Verify rollback HTTP verb and endpoint, response projections and scopes against Auth0 documentation.
- [ ] Configure MCP_PROTECTED_RESOURCE_IDS with connector application, API resource server, connection and Action IDs; verify inventory completeness. Until configured, affected writes fail closed.
- [ ] Complete lockout safeguards for indirect role, connection and trigger changes; grant and tenant writes intentionally blocked.
- [ ] Complete structured audit logging with durable retention and request correlation; never log inputs or secrets.
- [ ] Complete Action creation/update schema by operation, trigger binding management, secure password workflows, user roles/permissions, role permissions, API scopes, general connection configuration, client grants and tenant settings.
- [ ] Verify pagination and filters for every endpoint; expand redaction and safe output projections.
- [ ] Verify exact scope manifest against official API documentation and actual grants.
- [ ] Run remote and upstream regression suites, typecheck, lint, build; verify Vercel production and authenticated discovery. No live mutations without explicit confirmation.

## Subsequent implementation

- [x] RBAC route definitions (43afff7), owner role preflight (5effc9a), trigger discovery and general application connection enablement (65cadf0).
- [x] 24 remote regression cases and isolated npm run test:remote command (28118ac).
- [ ] Execute remote suite; no passing result established yet.
- [ ] Verify v0.3.4 deployment and authenticated discovery.
- [ ] Complete protected inventory, trigger write safeguards, secure password workflows, grant preflight, tenant settings, durable audit retention, and exact documented scope manifest.

## v0.3.5–v0.3.9 milestones

- [x] Client grant target preflight (b4e6241).
- [x] Cloud regression workflow; dependency resolution workaround (6feef85). 28/28 passed at baseline.
- [x] Authenticated live application listing returned seven applications; expanded discovery still unresolved.
- [x] Auth0-managed password recovery and optional identifier guard correction (5656df8); 33-case workflow successful.
- [x] Guarded non-login trigger binding updates and safe tenant profile changes (dd68c4d); remote and upstream workflows successful at 43a63cd (runs 47768683647 and 47768683609).
- [x] Server-generated database user provisioning and restricted database option merging (4d3c0d0), six tests added (6c346f4).
- [ ] Verify 46-case suite and v0.3.9 deployment.
- [ ] Complete credential-safe social/enterprise updates, protected inventory configuration, durable auditing and scope manifest. Login-critical trigger writes remain disabled. Provisioning and recovery require live verification with explicit target approval. No credentials or live tenant mutations performed.

## v0.4.0–v0.4.1 audit milestones
- [x] Required acknowledged audit before administrative writes (c0c5f82); both CI workflows passed.
- [x] Private Vercel Blob store auth0-admin-audit created and attached; BLOB_READ_WRITE_TOKEN presence verified without reading credentials.
- [x] Private non-overwriting audit storage implementation (bdb602e).
- [x] Five audit regression tests; all 51 remote cases passed in run 47770647579 at 7f2df85.
- [x] Fixed no-param-reassign lint failure (d683b07); fresh CI verification pending.
- [ ] Live audit persistence smoke test, latest production verification, protected resource inventory, credential-safe provider updates, exact scope manifest and full App-backed discovery remain outstanding.
