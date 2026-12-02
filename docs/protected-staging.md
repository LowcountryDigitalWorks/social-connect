# Protected synthetic staging release

This is a release procedure, not deployment authorization. No customer data, live social-provider requests, provider credentials, publishing or commercial use are allowed in the synthetic pilot. The public repository deliberately contains no account IDs, real domains, application audiences, identity assignments, credentials or resource identifiers. Resolve those privately against the approved deployment target.

## 1. Freeze and qualify source

- Record exact repository, branch, commit, tree, review disposition and current mandatory CI/security checks. A moved head requires reconciliation; do not transfer an older acceptance blindly.
- Run the commands in the [README](../README.md), including the deterministic embedded-asset check.
- The Worker entrypoint is `src/worker-entry.mjs`. Its runtime module closure is exactly the entrypoint, `staging-worker.mjs`, `staging-assets.mjs`, `access-identity.mjs`, `http-boundary.mjs` and `d1-session.mjs`. The generated asset module embeds the five reviewed UI assets. Do not upload test files, harnesses, archives, repository docs or private configuration.
- Run `bundle=$(mktemp); node src/build-worker-bundle.mjs > "$bundle"` from a clean, trusted checkout. The offline builder emits exact module bytes (base64), lengths, SHA-256 digests and a deterministic bundle digest; rejects missing, oversized, symlinked or stale embedded files; and never reads environment configuration. Do not interpret the bundle as reviewed deployment authorization or a secret scan. Keep it temporary; remove it with `rm -- "$bundle"` after verification; never upload or commit the output automatically.
- Record module hashes and build provenance. Use the current approved Cloudflare tooling or documented multipart version upload API. No production deployment from a developer checkout.

## 2. Preflight existing resources

Inspect the specific approved staging Worker, current deployed version and its settings; dedicated D1 database/schema and row counts; all account and zone routes, custom domains, preview and workers.dev exposure; existing Access applications and overlapping policies. Record the previous deployment/route state for rollback. Stop on an unexpected active route, ambiguous resource identity or unexpected data.

Keep workers.dev and previews disabled. A real social-provider credential must not be accessible to the synthetic version. Preserve existing credential custody privately; do not retrieve, copy, destroy or implicitly inherit credentials to make the pilot work.

Verify current account entitlement, rate limiter availability, Access seat capacity and bounded included usage. No new spend.

## 3. Establish protection before exposure

Prefer a narrowly scoped **Worker-level Access application** if supported for the existing Worker and account; it covers the Worker's custom domains, routes and preview hostnames. Otherwise require an exact hostname-wide self-hosted application with independently verified route coverage. Never enable an unprotected temporary URL. Do not apply account-wide changes.

Use a deny-by-default policy, only explicitly authorized internal pilot identities, approved existing identity provider and short session duration compatible with the application's 900-second maximum JWT age. Validate issuer, audience, signed subject, session expiry and role assignment using actual synthetic pilot login evidence, not a claimed email or a browser-supplied role. No bypass or everyone policy. Check alternate URL and path coverage; do not rely on a name search alone.

Proposed staging configuration contract (placeholders only):

| Binding | Expected type / value |
| --- | --- |
| SOCIAL_DB | dedicated staging D1 |
| SOCIAL_RATE_LIMITER | supported rate limit binding; namespace unique to this use, proposed 30 requests per 60 seconds per authenticated principal, verify entitlement and behavior |
| SOCIAL_STAGING_MODE | plain text: synthetic-only |
| SOCIAL_STAGING_CONFIG | private trusted configuration with exact HTTPS origin, Access issuer/audience, and bounded subject-to-tenant/role assignments |

The rate limiter is a per-location control, not a strict global quota or pre-auth abuse defense. Verify that Access and approved perimeter controls protect authentication-related traffic. The proposal is not a provider-side configuration.

## 4. Upload without activation; review then deploy

Cloudflare separates version upload from traffic deployment. After the actual source and runtime-change gates are satisfied, upload the exact reviewed module closure as an inactive version with explicitly enumerated bindings. No implicit secret inheritance. Verify the version's module/configuration identity and binding names/types; do not disclose secret values. Verify preview/version URLs remain disabled.

Only after the protection, cost, rollback and independent security gates are satisfied, activate the reviewed version on the isolated staging target. Re-read deployment state, actual version, bindings, Access app/policy and exposure. Add the approved custom hostname only within the authorized change scope; preserve existing website/DNS/email infrastructure. Cloudflare custom-domain creation can create DNS and certificates, so treat it as a consequential routing change. Do not create a new domain, client account or separate service merely for this proof.

## 5. Required runtime acceptance

Test with fictional data and authorized internal test identities only. Capture sanitized outcomes, never JWTs, invitation codes, attempt codes, cookies, customer identifiers or raw headers.

| Check | Expected |
| --- | --- |
| Anonymous requests to HTML, JS, CSS and API | Denied; no data |
| Wrong role, tenant, subject, audience or expired JWT | Denied; no mutation |
| Valid agency login | Agency interface and scoped clients only |
| Valid customer login | Customer interface only |
| Invitation issuance and intended-recipient redemption | One atomic attempt; hashed codes; no provider authorization |
| Concurrent redemption, replay, wrong recipient and expired invitation | At most one valid attempt; no unrelated writes |
| Valid replacement of expired attempt | Only same authorized scope changes |
| Cancellation and status | Truthful local state; never provider revocation |
| Rate limit, key refresh, disabled mapping and malformed input | Fail closed |
| Unknown, source, test or archive routes; alternate hosts | No unintended exposure |
| Network inspection | No social-provider traffic and no credentials in browser |
| End of pilot | Remove only exact synthetic rows; verify baseline counts |

A real browser must exercise Access and the Worker against actual D1 batch behavior; SQLite fixtures or the REST query endpoint do not substitute for this proof. If orphaned expired records after assignment transfer block a new attempt, stop and route a separately authorized scoped cleanup; never widen user-triggered writes to unrelated tenants.

## 6. Rollback and evidence

On failed authorization, leakage, unexpected routing, cost, data drift or regression: close the approved staging exposure, stop test activity, retain sanitized evidence and revert to the previously verified safe deployment when appropriate. Code rollback does not roll back D1 data, Access policy or DNS; independently restore/verify each affected resource using the approved rollback plan. Never re-expose an older unqualified Worker. Leave provider credential custody intact.

Record exact candidate, version, protection/policy and route verification, runtime results, cleanup, cost, unresolved issues and review disposition in the owning workstream. Do not call the pilot complete if any required proof is missing. Live provider account correlation, customer authorization and production readiness remain separate gates.

## Official references

- [Cloudflare Worker Access](https://developers.cloudflare.com/workers/configuration/cloudflare-access/)
- [Cloudflare versions and deployments](https://developers.cloudflare.com/workers/versions-and-deployments/)
- [Version upload API](https://developers.cloudflare.com/api/resources/workers/subresources/scripts/subresources/versions/methods/create/)
- [Rate limiting binding](https://developers.cloudflare.com/workers/runtime-apis/bindings/rate-limit/)
- [Access session management](https://developers.cloudflare.com/cloudflare-one/access-controls/access-settings/session-management/)
- [Custom domains](https://developers.cloudflare.com/workers/configuration/routing/custom-domains/)
