# RFCs

An RFC describes a change before it is built: what to build, how to test it,
and what must not break.

| Document | Answers |
|---|---|
| [ADR](../docs/src/expert/adr/README.md) | *Why* is it designed like this? |
| RFC | *What* exactly is to be built? |
| [ROADMAP](../ROADMAP.md) | *When*? |
| [CHANGELOG](../CHANGELOG.md) | What *was* released? |

## Lifecycle

The folder says what state an RFC is in. The status line in the file agrees
with it and says more.

| Folder | State |
|---|---|
| `proposed/` | Written, not approved. Do not start. |
| `accepted/` | The owner approved it, and something is still open |
| `done/` | Released, and the status says how we know that it works |
| `archive/` | Withdrawn or replaced |
| `handoffs/` | Instructions for carrying out an RFC |

RFCs are never deleted, and numbers are never used again.
[RFC 000](./done/000-rfc-lifecycle-policy.md) has all rules. **Next number:
191.**

**When you move a file**, do it all in one commit: change its status, this
page and all links to it. `scripts/drift-scan.sh` fails if a link breaks or
if an RFC is missing on this page.

The status in `done/` has one of four words
([RFC 151](./done/151-done-cannot-distinguish-shipped-from-working.md)):
`exercised` (a check in CI fails if it stops working), `observed` (someone
ran it), `reviewed` (someone read the code and its callers) or `unknown`. A
P0 or P1 needs at least `observed`. Older RFCs often have none.

## Accepted

| RFC | Subject | Open |
|---|---|---|
| [131](./accepted/131-mockup-adoption-strategy.md) | Mockup adoption strategy | Slices 3 to 6 (safety, alerts, cost, config) and the shared page frame |
| [133](./accepted/133-build-reproducibility.md) | Frontend build reproducibility | Second half, not scheduled |
| [152](./accepted/152-the-admin-surfaces-documented-csrf-control-is-not-the-real-one.md) | The admin surfaces' documented CSRF control is not the real one | Eighteen admin routes that rest on `SameSite=Strict` |
| [161](./accepted/161-six-operator-pages-promise-data-and-render-none.md) | Six operator console pages promise data and render none | The pages that are slices 3 to 6 of 131 |
| [163](./accepted/163-two-route-extractors-two-blind-spots.md) | Two route extractors, two blind spots: the duplicate-route guard covers 105 of 193 | All of it |
| [165](./accepted/165-the-gates-exemption-lists-are-unvalidated.md) | The gate's exemption lists are unvalidated, and the longest one need not exist | §4, not scheduled |
| [166](./accepted/166-reachability-stops-at-the-crate-boundary.md) | Reachability stops at the crate boundary | All of it; the count comes first |
| [171](./accepted/171-the-arm-is-written-and-the-error-is-never-produced.md) | The arm is written, and the error is never produced | Q2, comparing the in-memory adapter with D1 |
| [176](./accepted/176-the-ui-is-measurably-hostile-to-older-eyes.md) | The UI is measurably hard for older eyes, and the a11y gate cannot see it | §6.2 and §6.3, text sizes and control heights |
| [177](./accepted/177-the-security-centre-leads-with-account-deletion.md) | The security centre leads with account deletion, and other things only the running screens show | §4.4, adding a passkey in the browser |
| [185](./accepted/185-multilanguage-is-required-and-the-csr-app-has-no-locale-at-all.md) | Multilanguage is required, and the CSR app has no locale input at all | The server-rendered pages |
| [189](./accepted/189-finish-the-tenancy-console.md) | Finish the tenancy console | All of it, planned for 0.113.0 |
| [190](./accepted/190-requirements-the-code-does-not-meet.md) | Three requirements the code does not meet | All of it, planned for 0.114.0 |

## Proposed

RFCs 119 to 124 belong to the assurance work that
[ADR-020](../docs/src/expert/adr/020-security-assurance-posture.md) explains,
where `Tier` and `Category` are defined as well. RFC 116 did not reach
`ports::repo`; 119 covers that.

| RFC | Subject |
|---|---|
| [110a](./proposed/110a-rate-limit-summary.md) | Rate limit summary surface (deferred) |
| [112](./proposed/112-worker-auth-macro-batch-migration.md) | Worker auth macro batch migration |
| [119](./proposed/119-tenant-scoped-repository-apis.md) | Tenant boundary and scoped repository APIs |
| [120](./proposed/120-authz-core-sealing-and-property-tests.md) | Authorization decision core: sealing and property tests |
| [121](./proposed/121-security-state-machine-testing.md) | Security state-machine testing with proptest |
| [122](./proposed/122-fuzzing-untrusted-input-boundaries.md) | Fuzzing strategy for untrusted input boundaries |
| [123](./proposed/123-audit-event-completeness.md) | Audit event completeness for privileged operations |
| [124](./proposed/124-formal-methods-pilot.md) | Lightweight model-checking pilot (TLA+ on the refresh-token family lifecycle) |
| [144](./proposed/144-introspection-reveals-family-existence.md) | Introspection reveals that a token family exists |

## Archive

| RFC | Subject | Reason |
|---|---|---|
| [019](./archive/019-rfc-lifecycle-policy.md) | RFC lifecycle policy | Replaced by RFC 000 |
| [186](./archive/186-crates-io-publication.md) | crates.io publication: reserve the names now, publish later | Withdrawn. The conditions are in [Releasing](../docs/src/expert/releasing.md#publishing-to-cratesio). |

## Done

The release is in the status line of each file, or in the changelog.

| RFC | Subject |
|---|---|
| [000](./done/000-rfc-lifecycle-policy.md) | RFC lifecycle policy |
| [001](./done/001-id-token-issuance.md) | OIDC `id_token` issuance |
| [002](./done/002-client-secret-hash-resolution.md) | `oidc_clients.client_secret_hash` documentation drift resolution |
| [003](./done/003-property-based-tests.md) | Property-based tests for crypto round-trips and `redirect_uri` matcher |
| [004](./done/004-webauthn-typed-error-responses.md) | WebAuthn error → typed client responses |
| [005](./done/005-cargo-fuzz-jwt-parser.md) | `cargo fuzz` for the JWT parser surface |
| [006](./done/006-csp-without-unsafe-inline.md) | CSP without `'unsafe-inline'` (per-request nonces) |
| [007](./done/007-attack-surface-review-cadence.md) | Cesauth-specific attack-surface review cadence |
| [008](./done/008-eliminate-otp-in-audit.md) | Eliminate plaintext OTP in audit log |
| [009](./done/009-introspection-aud-correctness-and-fail-closed.md) | Introspection access-token `aud` correctness + audience-gate fail-closed |
| [010](./done/010-magic-link-real-delivery.md) | Magic Link real delivery — mailer port + provider adapters |
| [011](./done/011-worker-layer-hardening.md) | Worker-layer hardening — CSRF RNG, env validation, duplicate routes, duplicate ADR file |
| [012](./done/012-doc-and-repo-hygiene.md) | Documentation and repo hygiene — README drift, `migrate.rs` split, dev directive corrections |
| [013](./done/013-operational-envelope.md) | Operational envelope — Cloudflare plan baseline, bundle budget, cron sizing, `nodejs_compat` review |
| [014](./done/014-audit-append-performance.md) | Audit append performance — D1 contention under high-rate events |
| [015](./done/015-request-traceability.md) | Request traceability — correlation ID + lifecycle log + audit cross-link |
| [016](./done/016-admin-scope-badge.md) | Admin scope badge — system vs tenant visible everywhere |
| [017](./done/017-oidc-audience-admin-editor.md) | OIDC client audience-scoping admin editor |
| [018](./done/018-preview-and-apply-pattern.md) | Preview-and-apply pattern for destructive admin operations |
| [020](./done/020-migration-chain-hygiene.md) | Migration chain hygiene — fresh-DB construction, FK rebuild, case-insensitive email |
| [021](./done/021-user-fk-cascade-alignment.md) | User-scoped FK and cascade alignment |
| [022](./done/022-permission-catalog-seed-sync.md) | Permission catalog and built-in role seed sync |
| [023](./done/023-tenant-boundary-integrity.md) | Tenant boundary integrity — composite indexes and service-layer cross-tenant validation |
| [024](./done/024-d1-index-restoration.md) | D1 index restoration and tuning |
| [025](./done/025-workers-operational-readiness.md) | Workers operational readiness — bundle size CI, `nodejs_compat` measurement, plan budgeting |
| [026](./done/026-introspect-hot-path-consolidation.md) | `/introspect` hot path consolidation |
| [027](./done/027-accessibility-and-route-contracts.md) | Accessibility verification and route-addition checklist |
| [028](./done/028-changelog-roadmap-volume-policy.md) | CHANGELOG / ROADMAP volume policy — historical archive split, summary-style maintenance |
| [029](./done/029-rustfmt-toml-review.md) | `rustfmt.toml` necessity review |
| [030](./done/030-magic-log-sanitization.md) | Category::Magic + mailer log sanitization |
| [031](./done/031-mailer-enum-dispatcher.md) | MagicLinkMailer enum dispatcher |
| [032](./done/032-forward-repair-migration.md) | Forward repair migration for existing DBs |
| [033](./done/033-oidc-nonce-in-id-token.md) | OIDC nonce reflected in id_token |
| [034](./done/034-introspect-handler-wiring.md) | /introspect handler wired to find_auth_view |
| [035](./done/035-ci-gate-completeness.md) | CI gate completeness |
| [036](./done/036-audit-request-id-wiring.md) | Audit request_id end-to-end wiring |
| [037](./done/037-groups-fk-on-delete-fix.md) | Groups composite FK ON DELETE semantics fix |
| [038](./done/038-nodejs-compat-removal.md) | nodejs_compat removal |
| [039](./done/039-docs-drift-cleanup.md) | Docs drift cleanup + drift-scan hardening |
| [040](./done/040-oidc-userinfo-endpoint.md) | OIDC /userinfo endpoint |
| [041](./done/041-token-service-refactor.md) | Token service type parameter refactor |
| [042](./done/042-preview-apply-config-edit.md) | Preview-and-apply adoption: config_edit (LOG_LEVEL) |
| [043](./done/043-invitation-tokens.md) | Invitation tokens |
| [044](./done/044-deletion-requests.md) | User deletion requests (GDPR / account deletion) |
| [045](./done/045-audit-event-kinds.md) | Audit EventKind additions for RFC 043/044 |
| [046](./done/046-invitation-worker-layer.md) | Invitation token worker layer |
| [047](./done/047-deletion-worker-layer.md) | Deletion request worker layer |
| [048](./done/048-subscription-service.md) | Subscription + plan quota service |
| [049](./done/049-accept-invite-full-flow.md) | /accept-invite full implementation |
| [050](./done/050-migrate-test-sql-coverage.md) | migrate-test SQL coverage for invitation/deletion |
| [051](./done/051-credential-tenant-id.md) | Add tenant_id to credential tables (data review P2) |
| [052](./done/052-authz-service-hardening.md) | Authorization service hardening |
| [053](./done/053-session-audit-hardening.md) | Session audit and cleanup hardening |
| [054](./done/054-oidc-pkce-coverage.md) | OIDC and PKCE tests |
| [055](./done/055-tenancy-service-tests.md) | Tenancy service tests |
| [056](./done/056-soft-delete-service.md) | Soft-delete service |
| [057](./done/057-totp-storage-tests.md) | TOTP storage tests |
| [058](./done/058-tenant-onboarding-e2e.md) | Tenant onboarding, tested end to end |
| [059](./done/059.md) | Tests for admin policy and introspection |
| [060](./done/060.md) | Tests for JWT claims |
| [061](./done/061.md) | Documentation: data model and admin operations |
| [062](./done/062.md) | Documentation: migration procedures |
| [063](./done/063.md) | Coverage, with 059 to 062; no subject was recorded |
| [064](./done/064.md) | Coverage, with 059 to 062; no subject was recorded |
| [065](./done/065-token-request-tests.md) | oidc/token.rs classify() + TokenResponse tests |
| [066](./done/066-tenant-admin-ui-invitations.md) | Tenant admin UI: invitation page |
| [067](./done/067-tenant-admin-ui-deletions.md) | Tenant admin UI: deletion requests page |
| [068](./done/068-tenant-status-console.md) | Tenancy console: tenant suspend/restore |
| [069](./done/069-webauthn-cose-tests.md) | webauthn/cose.rs tests |
| [070](./done/070-final-roadmap-cleanup.md) | ROADMAP update + versions_mapping + final sweep |
| [071](./done/071-footer-version-hygiene.md) | Footer version hygiene + drift-scan reinforcement |
| [072](./done/072-html-lang-locale.md) | `<html lang>` attribute locale binding |
| [073](./done/073-tenant-admin-scope-badge.md) | One scope badge for the tenant area |
| [074](./done/074-generic-auth-failure-audit.md) | Generic auth failure copy audit |
| [075](./done/075-security-summary-card.md) | Security Center mobile state summary card |
| [076](./done/076-recovery-code-save-gate.md) | Confirm that recovery codes were saved |
| [077](./done/077-skip-to-content-link.md) | Skip-to-content link (WCAG 2.4.1) |
| [078](./done/078-tenant-admin-i18n.md) | Tenant area in two languages, with rendering tests |
| [079](./done/079-magic-link-not-configured.md) | Notice when mail is not configured |
| [080](./done/080-audit-log-export.md) | Audit log filtered export (CSV/JSONL) |
| [081](./done/081-cron-pass-status.md) | Cron pass status surface |
| [082](./done/082-084-misc.md) | Shared design tokens for the tenant area |
| [085](./done/085-jwt-signer-tests.md) | JWT signer coverage |
| [086](./done/086-authz-service-tests.md) | authz/service.rs coverage |
| [087](./done/087-webauthn-auth-reg-tests.md) | WebAuthn authentication.rs + registration.rs coverage |
| [088](./done/088-i18n-module-tests.md) | i18n.rs locale resolution tests |
| [089](./done/089-jwt-proptests-coverage.md) | jwt/proptests.rs property-based test expansion |
| [090](./done/090-cron-record-kv-integration.md) | Cron pass KV record writing |
| [091](./done/091-admin-service-tests.md) | admin/service.rs unit tests |
| [092](./done/092-er-diagram.md) | ER diagram + data model documentation |
| [093](./done/093-saas-acceptance-report.md) | SaaS acceptance criteria validation report |
| [094](./done/094-feature-flag-route-enforcement.md) | Feature flag enforcement at route layer |
| [095](./done/095-quota-enforcement.md) | Quota enforcement at tenant operations |
| [096](./done/096-shared-utilities-extraction.md) | Shared utilities extraction |
| [097](./done/097-i18n-split-modules.md) | Split i18n.rs into surface-grouped sub-modules |
| [098](./done/098-templates-split.md) | Split templates.rs by surface |
| [099](./done/099-admin-service-split.md) | Split admin/service.rs by responsibility |
| [100](./done/100-worker-auth-boilerplate.md) | Worker route auth boilerplate consolidation |
| [101](./done/101-dead-code-cleanup.md) | Dead code and unused imports cleanup |
| [102](./done/102-ui-route-paths-centralization.md) | UI route path centralization |
| [103](./done/103-timing-constants-centralization.md) | TTL and timing constants catalog |
| [104](./done/104-audit-summary-index.md) | Code audit summary index (v0.65.0) |
| [105](./done/105-admin-frame-design-token-unification.md) | Admin / tenant_admin / tenancy_console frame design-token unification |
| [106](./done/106-security-center-i18n-closure.md) | Security Center i18n closure (TOTP enabled / disable / recovery banners) |
| [107](./done/107-recovery-code-pluralization.md) | Recovery code pluralization (ADR-013 §Q4 closure) |
| [108](./done/108-ui-template-route-catalog-migration.md) | UI template route-catalog migration |
| [109](./done/109-audit-log-viewer-ui.md) | Audit log viewer UI surface |
| [110](./done/110-safety-controls-alignment.md) | Safety controls dashboard alignment audit |
| [110b](./done/110b-turnstile-configured-indicator.md) | Turnstile configured indicator |
| [110c](./done/110c-refresh-reuse-summary.md) | Refresh-token reuse alerts summary |
| [110d](./done/110d-totp-key-status-indicator.md) | TOTP key status indicator |
| [110e](./done/110e-safety-controls-landing-section.md) | Open-runbook hyperlink + Safety controls landing section |
| [111](./done/111-date-rendering-policy.md) | Date rendering policy (ADR-013 §Q4 closure / date side) |
| [113](./done/113-ui-rendering-acceptance-harness.md) | UI rendering acceptance harness |
| [116](./done/116-security-type-modeling-baseline.md) | Security-critical type modeling baseline |
| [117](./done/117-authorization-code-lifecycle-assurance.md) | Authorization code lifecycle assurance |
| [118](./done/118-refresh-rotation-assurance.md) | Refresh token rotation and reuse-detection assurance |
| [125](./done/125-release-gate-integrity-restoration.md) | Release-gate integrity restoration |
| [126](./done/126-documentation-rename-sweep-and-drift-rule.md) | Documentation rename sweep and drift-scan crate-name rule |
| [127](./done/127-csr-bundle-buildability.md) | CSR bundle buildability and its missing gate |
| [128](./done/128-observability-audit-architecture-correction.md) | Correct the audit architecture in the observability guide |
| [129](./done/129-drift-scan-coverage.md) | Drift-scan coverage: the `crates/` blind spot |
| [130](./done/130-deployable-frontend-bundle.md) | Deployable frontend bundle |
| [132](./done/132-view-rendering-policy.md) | View rendering policy |
| [134](./done/134-router-pattern-conflict.md) | Router pattern conflict: cesauth serves no requests |
| [135](./done/135-wasm-under-csp.md) | WebAssembly under the Content Security Policy |
| [136](./done/136-backend-test-rot.md) | Backend test rot: 159 tests that do not compile, behind a false exclusion |
| [137](./done/137-token-endpoint-client-binding.md) | `/token` authenticates no client and binds no code |
| [138](./done/138-ci-gate-set-parity.md) | The gate set we describe is not the gate set CI runs |
| [139](./done/139-refresh-token-lifetime.md) | Refresh tokens never expire |
| [140](./done/140-challenge-expiry-at-read.md) | Challenge stores do not enforce expiry at read |
| [141](./done/141-oidc-client-registration.md) | OIDC client registration has no API |
| [142](./done/142-ci-has-never-executed.md) | CI runs, and four of its gates are red |
| [143](./done/143-totp-verify-without-javascript.md) | A no-JavaScript user is stranded at the second factor |
| [145](./done/145-admin-pages-answer-200-and-render-not-found.md) | Thirty-five admin pages answer 200 and render "Not Found" |
| [146](./done/146-admin-csp-nonce-cannot-match-its-document.md) | The admin surface's CSP nonce cannot match its own document |
| [147](./done/147-deletion-requests-are-audited-but-never-performed.md) | Deletion requests are audited but never performed |
| [148](./done/148-deletion-leaves-the-email-address-behind.md) | Account deletion leaves the user's email address behind |
| [149](./done/149-no-user-can-request-their-own-deletion.md) | No user can request their own deletion, and the endpoint that would do it answers unreadably |
| [150](./done/150-the-csp-nonce-is-per-isolate-not-per-request.md) | Outside the admin console, the CSP nonce is per-isolate, not per-request |
| [151](./done/151-done-cannot-distinguish-shipped-from-working.md) | `done/` cannot distinguish "shipped" from "works" |
| [153](./done/153-an-invitation-grants-nothing.md) | An invitation grants nothing |
| [154](./done/154-the-second-factor-is-never-audited.md) | The second factor is never audited |
| [155](./done/155-two-p0-guarantees-rest-on-nothing-that-fails.md) | Two P0 security guarantees rest on nothing that fails |
| [156](./done/156-the-gate-set-has-no-gate.md) | The gate set has no gate |
| [157](./done/157-unrouted-handlers-and-the-warnings-gate.md) | Sixteen unrouted route handlers, and the gate they are blocking |
| [158](./done/158-no-tenant-but-the-default-has-a-reachable-console.md) | No tenant but the default has a reachable admin console |
| [159](./done/159-nine-dead-handlers-no-lint-can-see.md) | Nine dead handlers no lint can see |
| [160](./done/160-every-constraint-failure-is-a-conflict.md) | Every constraint failure is a `Conflict` |
| [162](./done/162-two-console-pages-fetch-urls-nothing-serves.md) | Two console pages fetch URLs nothing serves |
| [164](./done/164-the-link-sweep-rfc-000-mandates-is-unenforced.md) | The link sweep RFC 000 mandates is unenforced, and nine links rotted |
| [167](./done/167-nothing-takes-a-new-operator-to-production.md) | Nothing takes a new operator from zero to production |
| [168](./done/168-the-release-record-does-not-reconcile.md) | The release rules are written and unenforced |
| [169](./done/169-the-book-does-not-contain-eleven-of-its-own-pages.md) | The book does not contain eleven of its own pages, and one in-book link already 404s |
| [170](./done/170-no-gate-can-drive-a-credentialed-flow.md) | No gate can drive a credentialed flow, and two findings are stuck behind that |
| [172](./done/172-passkey-registration-authenticates-nobody.md) | Passkey registration authenticates nobody, and names its own subject |
| [173](./done/173-the-session-index-audit-has-never-read-a-row.md) | The session-index audit has never read a row, and reports success daily |
| [174](./done/174-applying-a-log-level-writes-an-audit-event-for-nothing.md) | Applying a log level writes an audit event for something that cannot happen |
| [175](./done/175-disabling-an-admin-token-reports-success-without-checking.md) | Disabling an admin token reports success without checking, and audits it |
| [178](./done/178-the-end-user-app-ships-no-stylesheet.md) | The end-user app ships no stylesheet, and renders in Times New Roman |
| [179](./done/179-r2a-left-the-stylesheet-behind.md) | R2a imported the components and left the stylesheet behind |
| [180](./done/180-r2b-is-forty-seven-keys-not-a-catalog-merge.md) | R2b is forty-seven keys, not a catalog merge, and it stopped being blocked on 2026-09-24 |
| [181](./done/181-minor-is-the-default-release-level.md) | Minor is the default release level; patch is the exception that must argue for itself |
| [183](./done/183-verus-narrow-pilot.md) | Verus narrow pilot: one proof obligation on the TOTP truncation |
| [184](./done/184-readonly-can-erase-the-tamper-alarm.md) | A ReadOnly admin can erase the audit chain's tamper alarm, and nothing records that they did |
| [187](./done/187-the-audit-log-cannot-say-who-did-it.md) | The audit log records what happened and, where it matters most, not who did it |
| [188](./done/188-the-chain-vouches-for-the-payload-the-console-shows-the-columns.md) | The chain vouches for the payload; the console shows the columns |
