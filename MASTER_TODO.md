# Auth0 Admin MCP — canonical development milestone

Updated 2026-12-07. Repository: bkhynes/auth0-admin-mcp; branch: main.
Production: https://auth0-admin-mcp.vercel.app/api/mcp
Remote entry point: api/mcp.js (separate from upstream CLI).

## Verified checkpoint — v0.4.2

- Production source commit: 52fd3822c8e8f20d985fa33f90e3e2d25df677d8.
- Vercel production deployment dpl_A8T4wvGzdQYXCkTJ4ffJNvk87JvH: READY, production alias confirmed.
- Remote regression workflow 47771631926 and upstream Build and Test workflow 47771631816 both successful for that source commit.
- Last explicitly counted regression result: 51/51 at 7f2df85, run 47770647579.
- 65 source tool definitions; full authenticated ChatGPT discovery not verified. Previously only three tools surfaced; application listing returned seven applications.
- Private Vercel Blob store auth0-admin-audit provisioned and BLOB_READ_WRITE_TOKEN presence confirmed without reading its value. Storage acknowledgement required before administrative writes. Live audit persistence not yet verified.
- Private App-backed plugin ID plugin_asdk_app_6b0f9275c9a08191a47cd673fc6c67ff. Its .app.json and .codex-plugin/plugin.json were inspected. Preserve existing App binding and OAuth configuration; manifest version alone does not establish refreshed discovery.

## Remaining work in dependency order

- [ ] M1 — Verify new diagnostics: add executable tests for auth0_get_protection_status and auth0_verify_audit_storage, including owner-only access, confirmation, safe redaction and failures. Verify real synthetic audit writes using owner authentication, inspect storage acknowledgement and retention; no Auth0 tenant mutation. Verify deployment and runtime errors.
- [ ] M2 — Protected resource inventory: identify and verify actual connector OAuth client, M2M client, resource server, connections, login Actions, relevant roles and indirect dependencies. Configure MCP_PROTECTED_RESOURCE_IDS only after completeness checks; maintain fail-closed behavior. Extend preflight for indirect client/role/grant/trigger changes and prevent lockout. Verify live non-destructive protection diagnostics.
- [ ] M3 — Consolidated permission manifest: map each supported operation and preflight to current official Auth0 Management API scopes, verify methods and endpoints (especially Action rollback and connection client updates), compare against actual grants, report exact missing scopes. Do not broaden grants indiscriminately.
- [ ] M4 — Credential-safe social and enterprise connection management: verify provider-specific update semantics against official documentation, ensure secrets are neither returned nor overwritten, avoid unsafe full options replacement; add behavioral tests. Retain guarded database option updates and prohibit unverified credential-bearing writes.
- [ ] M5 — Full MCP discovery: investigate App registration refresh using authorized connector management capabilities, preserve identity and authentication bindings, verify authenticated tools/list and all intended tool definitions in ChatGPT. If unavailable, document exact user-side refresh steps and distinguish server catalog from registered catalog.
- [ ] M6 — Remaining API completeness: verify action lifecycle compatibility, pagination and filters across endpoints, safe output projections, secure provisioning/recovery, RBAC, grants and tenant settings. Login-critical trigger writes remain restricted. Explicitly confirm any destructive live operations and obtain target-specific approval for live provisioning/recovery tests.
- [ ] M7 — Final release: run remote and upstream regression suites, lint, typecheck/build; fix failures; verify Vercel production commit, authenticated discovery and actual audit persistence. Reconcile this backlog, record test counts, CI links and any deliberately unsupported capabilities. Do not declare completion while blockers remain.

## Standing development instructions

Continue implementation without routine acceptance; commit to main and verify automatic Vercel deployments. Fix actual failures and update this file after meaningful milestones. Use authorized cloud connectors only; never access Ben's MacBook or Desktop Commander. Preserve owner-only authentication, redact secrets, require explicit confirmation for destructive tenant operations, and do not weaken protections merely to pass tests. No live tenant mutations were performed in the audit milestone. Report actual evidence and limitations rather than status-only claims.

## Completed implementation history

- Recursive input validation and protected-resource gate; Action version listing/get/deploy/rollback routes (d18698ac); compatibility verification remains in M3/M6.
- RBAC routes (43afff7), owner role preflight (5effc9a), trigger discovery (65cadf0), remote tests (28118ac).
- Client grant preflight (b4e6241), cloud CI (6feef85), secure password recovery (5656df8), guarded non-login trigger and tenant profile updates (dd68c4d).
- Server-generated database provisioning and restricted database option merge (4d3c0d0), regression coverage (6c346f4).
- Acknowledged external audit requirement (c0c5f82); private Blob SDK (98ce21a); private non-overwriting audit records (bdb602e); five audit tests (7f2df85); ESLint correction (d683b07).
- Owner-authenticated protection status and synthetic audit storage probe (52fd382); both CI workflows and production deployment verified, live probe pending.

## Authentication activation evidence — 2026-12-07
- Auth0 Admin MCP inventory active: production dpl_GUxsBeTETggjUmz7z2WZMRxAWZzc READY; live diagnostics confirmed 11 protected identifiers, owner and management configuration, private audit configuration.
- RenderPilot Google owner Action de16c455-513e-469c-bc9a-c98323b1ab27 version 85384649-beb2-4c65-b5a6-b4f67b7cf0d4 verified deployed:true. Post-login binding and actual delegated Google consent remain unverified.
- Auth0 Admin MCP commit 9613966 adds narrowly scoped reviewed Action binding, refuses unrelated bindings and preserves general post-login prohibition; 29c5daf adds five regression cases. Remote MCP regression workflow 47777411053 succeeded; upstream workflow 47777411051 was in progress. New tool not yet discovered in ChatGPT.
- Vercel rejected new API deployment HTTP 402 api-deployments-free-per-day (100/day, retryAfter 86400). No billing changes or bypass. Next verify new deployment, authenticated discovery, binding and actual Google owner consent; do not declare authentication complete before then.

## HomePilot Google binding — 2026-12-11
- Source fix b81ea90: owner-approved additive Google binding for exact HomePilot client and connection; generic protection remains intact. Six regression cases added. CI, production deployment, live binding and HomePilot first-login readiness remain unverified.
