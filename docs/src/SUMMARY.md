# Summary

[Introduction](./introduction.md)
[Known limitations](./known-limitations.md)

---

# Getting started

- [Prerequisites](./beginner/prerequisites.md)
- [First local run](./beginner/first-local-run.md)
- [Your first OIDC flow with curl](./beginner/first-oidc-flow.md)
- [Inspecting state](./beginner/inspecting-state.md)
- [Resetting between runs](./beginner/resetting.md)
- [Troubleshooting](./beginner/troubleshooting.md)

# Integrating

- [Integrating an application](./integrating.md)

# Deploying

- [Deploying to production](./deployment/production.md)
- [Pre-flight checklist](./deployment/preflight.md)
- [Wrangler configuration](./deployment/wrangler.md)
- [Secrets and variables](./deployment/secrets.md)
- [Email delivery](./deployment/email-delivery.md)
- [Custom domains and DNS](./deployment/custom-domains.md)
- [Security headers](./deployment/security-headers.md)
- [Cron Triggers](./deployment/cron-triggers.md)
- [TOTP](./deployment/totp.md)
- [Several environments](./deployment/environments.md)

# Operating

- [Runbook](./deployment/runbook.md)
- [Observability](./deployment/observability.md)
- [Admin operations](./expert/admin-operations.md)
- [Admin console](./expert/admin-console.md)
- [Audit log](./expert/audit-log-hash-chain.md)
- [Backup and restore](./deployment/backup-restore.md)
- [Schema migrations](./deployment/migration-procedures.md)
- [Data migration](./deployment/data-migration.md)
- [Disaster recovery](./deployment/disaster-recovery.md)

# How it works

- [Requirements](./expert/requirements.md)
- [Architecture overview](./expert/architecture.md)
    - [Crate layout](./expert/crate-layout.md)
    - [Ports and adapters](./expert/ports-adapters.md)
    - [Storage responsibilities](./expert/storage.md)
    - [Data model](./expert/data-model.md)
- [OIDC internals](./expert/oidc-internals.md)
    - [Authorization](./expert/oidc-authorization.md)
    - [`prompt` and `max_age`](./expert/oidc-prompt-max-age.md)
    - [Tokens](./expert/oidc-tokens.md)
- [Passkeys (WebAuthn)](./expert/webauthn.md)
- [Sessions](./expert/sessions.md)
- [Tenancy](./expert/tenancy.md)
- [Security model](./expert/security.md)
    - [CSRF protection](./expert/csrf.md)
    - [Cookies](./expert/cookies.md)
    - [Rate limits and Turnstile](./expert/turnstile.md)
    - [Error messages](./expert/generic-error-policy.md)
    - [Security review schedule](./expert/attack-surface-review-cadence.md)
- [Logging](./expert/logging.md)
- [Languages](./expert/i18n.md)

# Contributing

- [Contributing](./expert/contributing.md)
- [Releasing](./expert/releasing.md)
- [Code style](./expert/code-style.md)
- [Interface principles](./expert/interface-principles.md)
- [View rendering policy](./expert/view-rendering-policy.md)
- [Route contracts](./expert/route-contracts.md)
- [Private document manifest](./expert/private-document-manifest.md)

# Reference

- [Endpoints](./appendix/endpoints.md)
- [Error codes](./appendix/error-codes.md)
- [Glossary](./appendix/glossary.md)

# Decisions and records

- [Architecture decision records](./expert/adr/README.md)
    - [ADR-001: Tenant-scoped URL shape](./expert/adr/001-tenant-scoped-url-shape.md)
    - [ADR-002: User-as-bearer mechanism](./expert/adr/002-user-as-bearer-mechanism.md)
    - [ADR-003: System-admin from tenant view](./expert/adr/003-system-admin-from-tenant-view.md)
    - [ADR-004: Anonymous trial promotion](./expert/adr/004-anonymous-trial-promotion.md)
    - [ADR-005: Data migration tooling](./expert/adr/005-data-migration-tooling.md)
    - [ADR-007: HTTP security response headers](./expert/adr/007-security-response-headers.md)
    - [ADR-008: OIDC id_token issuance](./expert/adr/008-id-token-issuance.md)
    - [ADR-009: TOTP as a second factor](./expert/adr/009-totp.md)
    - [ADR-010: Audit log hash chain](./expert/adr/010-audit-log-hash-chain.md)
    - [ADR-011: Refresh token reuse hardening](./expert/adr/011-refresh-token-reuse-hardening.md)
    - [ADR-012: Session hardening](./expert/adr/012-sessions.md)
    - [ADR-012: Session hardening (superseded draft)](./expert/adr/012-session-hardening.md)
    - [ADR-013: Internationalization](./expert/adr/013-i18n.md)
    - [ADR-014: Token Introspection](./expert/adr/014-token-introspection.md)
    - [ADR-015: Magic Link mail delivery port](./expert/adr/015-magic-link-mailer.md)
    - [ADR-016: Operational baseline](./expert/adr/016-operational-baseline.md)
    - [ADR-017: Audit append performance](./expert/adr/017-audit-append-performance.md)
    - [ADR-018: Request correlation ID](./expert/adr/018-request-traceability.md)
    - [ADR-019: Formal verification position](./expert/adr/019-formal-verification-position.md)
    - [ADR-020: Security assurance posture](./expert/adr/020-security-assurance-posture.md)
- [Security review 2026-Q4](./expert/security-review-2026-q4.md)
- [Security assurance audit, 0.80.2](./expert/security-assurance-audit-v0.80.2.md)
- [SaaS acceptance report, 0.64.0](./expert/acceptance-report.md)
- [Email verification audit, 0.25.0](./expert/email-verification-audit.md)
- [CSRF audit, 0.24.0](./expert/csrf-audit.md)
