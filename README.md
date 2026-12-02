# Social Connect

Secure, agency-managed social-account onboarding, built by Lowcountry Digital Works (LDW).

Social Connect is designed to help an agency invite the right customer to authorize the right social property, without collecting the customer's social-network password. It separates agency administration, customer consent, and provider-side authorization.

> **Development preview — synthetic staging only.** The default branch is not a released application. There is no public production endpoint or live social-account connection in this candidate. Do not enter real customer details, credentials, or social account tokens.

## Project status

| Capability | Current candidate |
| --- | --- |
| Agency portal | List assigned clients, issue one-time test invitations, cancel pending attempts |
| Customer portal | Redeem an invitation, check attempt state, clear local session |
| Identity | Cloudflare Access JWT verification and server-managed roles/tenant assignments |
| Storage | D1 session contract, hashed codes, transactional redemption and scoped expiration |
| Provider account selection | Offline planning contract; provider-specific correlation remains unproven |
| Client/project mapping | Read-only reconciliation candidate; not an automatic account linker |
| Live OAuth, publishing, reporting | Not enabled |
| Deployment | Protected synthetic runtime qualification and independent security review pending |

The [current development branch](https://github.com/LowcountryDigitalWorks/social-connect/tree/social-connect/dev13-staging) contains the integrated candidate. The [initial source PR](https://github.com/LowcountryDigitalWorks/social-connect/pull/1) is an earlier frozen review slice, not a production release.

## Intended workflow

1. An authenticated agency operator selects an authorized client and platform.
2. The server issues a short-lived, recipient-bound invitation.
3. The intended customer authenticates and enters the invitation code.
4. The server atomically redeems the code and records a synthetic attempt.
5. The customer can check status; the agency can cancel pending attempts.

A browser callback is observation only. It cannot establish provider ownership, successful account authorization or permission to integrate. Live provider verification is a separate future gate.

The current synthetic platform allowlist is Facebook, Instagram, LinkedIn, YouTube and Google Business Profile. This list does not establish that any live provider connection is available.

## Architecture

```mermaid
flowchart LR
  A[Agency portal] --> W[Worker request boundary]
  C[Customer portal] --> W
  I[Cloudflare Access] --> W
  W --> D[(D1 sessions)]
  W -. future verified adapter .-> P[Social provider]
  M[Client mapping reconciliation] -. reviewed assignments .-> D
```

The frontend is served from a fixed embedded asset allowlist. Authentication, tenant and role authorization, request validation and database changes occur on the server, not in the browser.

## Run the source tests

Requirements: Git and Node.js 22.13 or later in the Node 22 release line (the validated hosted runtime is Node 22.23.5). No package install, external provider credentials or cloud account is needed for the synthetic tests.

From a clean development checkout:

```sh
git clone https://github.com/LowcountryDigitalWorks/social-connect.git
cd social-connect
git checkout social-connect/dev13-staging
node --version
node src/build-static.mjs
git diff --exit-code -- src/staging-assets.mjs
node --test src/*.test.mjs
```

The test suite exercises the offline selection contract, identity verification, D1-style transactional sessions using local SQLite, HTTP authorization, browser transport, mapping reconciliation and static asset routing.

Latest verified source baseline before this documentation change: [DEV14 commit 3145f1c5](https://github.com/LowcountryDigitalWorks/social-connect/commit/3145f1c5de19e89c8c3b8b84bca3556daad2a29a) — [85/85 hosted tests passed](https://github.com/LowcountryDigitalWorks/social-connect/actions/runs/46940209332). A green source suite is not proof of production security or a deployed service.

## Repository guide

| Path | Purpose |
| --- | --- |
| `src/worker-entry.mjs` | Worker entrypoint |
| `src/staging-worker.mjs` | Protected runtime and static asset routing |
| `src/access-identity.mjs` | Trusted Access identity verification |
| `src/http-boundary.mjs` | Role-scoped HTTP API |
| `src/d1-session.mjs` | Database schema and session operations |
| `src/agency.html`, `src/connect.html` | Synthetic agency and customer interfaces |
| `src/staging-client.mjs`, `src/staging-ui.mjs` | Browser transport and UI state |
| `src/clienthub-mapping.mjs` | Read-only client/project mapping reconciliation |
| `src/selection.mjs` | Offline provider account selection |
| [Selection contract](docs/selection-contract.md) | Scope, correlation requirements and provider references |
| `src/*.test.mjs` | Synthetic regression tests |

## Staging and deployment boundaries

The source expects a dedicated D1 binding (`SOCIAL_DB`), an authenticated rate limiter (`SOCIAL_RATE_LIMITER`), explicit synthetic mode (`SOCIAL_STAGING_MODE=synthetic-only`) and trusted server configuration (`SOCIAL_STAGING_CONFIG`). The trusted configuration contains the intended HTTPS origin, Access issuer/audience and explicitly assigned identities. Real configuration belongs in approved private deployment settings, not Git.

See the [protected synthetic staging release procedure](docs/protected-staging.md) for the gated deployment sequence and runtime acceptance checklist. No deployment command is provided: this source is awaiting runtime and independent security qualification. A protected staging release must verify route coverage, Access policy, key rotation, rate limits, tenant isolation, database batch behavior, rollback and absence of provider-credential access. Never make the staging endpoint publicly accessible merely to demonstrate the interface.

## Security and contributions

Use synthetic fixtures only. Never commit passwords, OAuth tokens, API keys, client records, production identifiers or invitation codes. Do not open a public issue containing private vulnerability details. Use the repository owner's approved private security-reporting channel.

Changes should be narrowly scoped, reviewed on an exact candidate and validated with the test suite. Do not treat test results as permission to connect real accounts or publish content.

**License:** No reuse license has been established in this repository. Public visibility is not a grant of reuse rights.
