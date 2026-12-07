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
