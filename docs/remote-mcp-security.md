# Remote Auth0 Admin MCP

The public HTTP endpoint must deny requests until OAuth configuration is complete. Validate issuer, audience, expiration, signature and a configured owner subject using a trusted JWKS. Require an explicit API scope. Do not accept an Auth0 Management API token as the inbound connector credential.

Use a separate server-side machine-to-machine credential with minimal Management API scopes. Initially expose application and log reads only; add narrowly scoped callback repairs with approval and verification. Never expose local file or credential tools. Keep secrets in hosting environment variables.

Before enabling tools, test missing/expired/wrong-audience/wrong-subject tokens, OAuth discovery and ChatGPT initialization. A successful hosting build alone does not establish connector readiness.
