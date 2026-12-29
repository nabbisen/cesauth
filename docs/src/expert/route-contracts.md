# Route contracts

Every browser-facing and machine-facing route in `crates/backend/src/lib.rs`
is recorded here with six fields: **actor**, **audit kind**, **view**,
**rendering mode**, **rendering test** and **CSRF requirement**.

This table is the contract.  Adding a route to `lib.rs` without a
corresponding row here fails CI (see `scripts/route-contracts-check.sh`,
RFC 027).

**Rendering** (RFC 132) is `server` | `client` | `n/a`, per
[the view rendering policy](./view-rendering-policy.md). A route declared
`server` must not have its handler call `leptos_html_shell` — the script
checks that mechanically. A missing value fails the check the same way an
undocumented route does.

The CI check verifies that a row exists and that its rendering mode is
valid. It does not check the other cells, so review them when you change a
route. Many `POST` forms with a preview return HTML until the user confirms,
and "redirect" only after that.

---

## End-user auth routes

| Method | Path | Actor | Audit kind | View / template | Rendering | Rendering test | CSRF |
|---|---|---|---|---|---|---|---|
| GET | `/userinfo` | RP / end user | none (read) | JSON (UserInfoClaims) | n/a | n/a | N/A (bearer) |
| POST | `/userinfo` | RP / end user | none (read) | JSON (UserInfoClaims) | n/a | n/a | N/A (bearer) |
| GET | `/.well-known/openid-configuration` | RP / public | none | JSON | n/a | n/a | N/A (GET, JSON) |
| GET | `/jwks.json` | RP / public | none | JSON | n/a | n/a | N/A (GET, JSON) |
| GET | `/authorize` | Anonymous | none (read) | 302 to `/login`, or to the application | n/a | n/a | N/A (GET) |
| POST | `/token` | RP — authenticated on both grants (RFC 137): a client is public only if `client_type = public` with no stored secret hash; every other client must present its secret via `client_secret_basic` or `client_secret_post`. Codes and refresh families are bound to the client they were issued to | `token_issued` / `token_refresh_rejected` / `refresh_token_reuse_detected` / `refresh_rate_limited` | JSON | n/a | n/a | N/A (CORS preflight) |
| POST | `/revoke` | RP | `revocation_requested` | JSON | n/a | n/a | N/A (RFC 7009) |
| POST | `/introspect` | RS (confidential) | `token_introspected` / `introspection_audience_mismatch` / `introspection_rate_limited` | JSON | n/a | n/a | N/A (Authorization-only) |

## WebAuthn routes

| Method | Path | Actor | Audit kind | View / template | Rendering | Rendering test | CSRF |
|---|---|---|---|---|---|---|---|
| POST | `/webauthn/register/start` | authenticated user | none | JSON (challenge) | n/a | n/a | required (Content-Type) |
| POST | `/webauthn/register/finish` | authenticated user | `webauthn_registered` | JSON | n/a | n/a | required (Content-Type) |
| POST | `/webauthn/authenticate/start` | Anonymous | none | JSON (challenge) | n/a | n/a | N/A (no ambient credential) |
| POST | `/webauthn/authenticate/finish` | Anonymous | `webauthn_verified` / `auth_failed` | JSON | n/a | n/a | required (Content-Type) |

## Magic Link routes

| Method | Path | Actor | Audit kind | View / template | Rendering | Rendering test | CSRF |
|---|---|---|---|---|---|---|---|
| POST | `/magic-link/request` | Anonymous | `magic_link_issued` | `magic_link_sent_page_for` | server | `templates::tests::magic_link_sent_page_*` | required |
| POST | `/magic-link/verify` | Anonymous | `magic_link_verified` (+ `invitation_accepted` when completing an invite, RFC 153) | `complete_auth` redirect | server | n/a | required (form path) |

## User self-service routes (`/me`)

| Method | Path | Actor | Audit kind | View / template | Rendering | Rendering test | CSRF |
|---|---|---|---|---|---|---|---|
| GET | `/me/security` | Authenticated user | none (read) | Leptos shell | client | `templates::tests::security_center_*` | N/A (GET) |
| GET | `/me/security.json` | Authenticated user | none (read) | JSON (`SecurityCenterState`) | n/a | n/a | N/A (GET) |
| GET | `/me/security/sessions` | Authenticated user | none (read) | Leptos shell | client | n/a | N/A (GET) |
| GET | `/me/security/sessions.json` | Authenticated user | none (read) | JSON (`sessions`, `current_session_id`, `csrf_token`) | n/a | n/a | N/A (GET) |
| POST | `/me/security/sessions/revoke-others` | Authenticated user | `session_revoked_by_user` (bulk) | redirect + flash | client | n/a | required |
| POST | `/me/security/sessions/:session_id/revoke` | Authenticated user | `session_revoked_by_user` | redirect + flash | client | n/a | required |
| GET | `/me/security/totp/enroll` | Authenticated user | none (read) | Leptos shell | client | `templates::tests::totp_enroll_page_*` | N/A (GET) |
| GET | `/me/security/totp/enroll.json` | Authenticated user | none (read) | JSON (`qr_svg`, `secret_b32`, `csrf_token`) | n/a | n/a | N/A (GET) |
| POST | `/me/security/totp/enroll/confirm` | Authenticated user | `mfa_enrolled` | `totp_recovery_codes_page_for` | server | `templates::tests::totp_recovery_codes_*` | required |
| GET | `/me/security/totp/verify` | End user mid-auth | none (read) | `totp_verify_page_for` | server | `templates::tests::totp_verify_*` | N/A (GET) |
| POST | `/me/security/totp/verify` | End user mid-auth | `mfa_verified` / `mfa_failed` / `mfa_locked_out` | `complete_auth` redirect | server | n/a | required |
| POST | `/me/security/totp/recover` | End user mid-auth | `mfa_recovery_code_used` | `complete_auth` redirect | n/a | n/a | required |
| GET | `/me/security/totp/disable` | Authenticated user | none (read) | Leptos shell | client | n/a | N/A (GET) |
| GET | `/me/security/totp/disable.json` | Authenticated user | none (read) | JSON (`csrf_token`) | n/a | n/a | N/A (GET) |
| POST | `/me/security/totp/disable` | Authenticated user | `mfa_disabled` | redirect + flash | client | n/a | required |

## Top-level UI routes

| Method | Path | Actor | Audit kind | View / template | Rendering | Rendering test | CSRF |
|---|---|---|---|---|---|---|---|
| GET | `/` | Anonymous | none (read) | Leptos shell | server | n/a | N/A (GET) |
| GET | `/login` | Anonymous | none (read) | Leptos shell | server | n/a | N/A (GET) |
| GET | `/login.json` | Anonymous | none (read) | JSON (`csrf_token`), sets the CSRF cookie | n/a | n/a | N/A (GET) |
| POST | `/logout` | Authenticated user | `session_revoked` | redirect | n/a | n/a | required (Origin check) |

## Admin — system console (`/admin/console`)

| Method | Path | Actor | Audit kind | View / template | Rendering | Rendering test | CSRF |
|---|---|---|---|---|---|---|---|
| POST | `/admin/users` | System admin (bearer) | `admin_user_created` | JSON | n/a | n/a | N/A (bearer) |
| DELETE | `/admin/sessions/:id` | System admin (bearer) | `admin_session_revoked` | JSON | n/a | n/a | N/A (bearer) |
| GET | `/admin/login` | Admin token holder (pre-cookie) | `admin_login_failed` (unknown/disabled token only) | login form (no `?token=`) / confirmation page naming the identity + role, carrying a CSRF token (valid, resolvable `?token=`) — RFC 152 half B stage 2: no cookie is set on this GET any more | server | n/a | N/A (GET) |
| POST | `/admin/login` | Admin token holder (pre-cookie) | `admin_login_failed` (unknown/disabled token only) | redirect to `/admin/console`, or to `/admin/t/:slug` for a token bound to a tenant user, + sets `__Host-cesauth_admin` cookie | server | n/a | required |
| GET | `/admin/console` | System admin | none | overview page — nav + a bare reachability check, not the rollup RFC 161 found this doc overclaiming | client | n/a | N/A (GET) |
| GET | `/admin/console.json` | System admin | none | JSON (`csrf_token`) | n/a | n/a | N/A (GET) |
| GET | `/admin/console/cost` | System admin | none | placeholder — RFC 161 | client | n/a | N/A (GET) |
| GET | `/admin/console/safety` | System admin | none | placeholder — RFC 161 | client | n/a | N/A (GET) |
| POST | `/admin/console/safety/:bucket/verify` | System admin (bearer) | `admin_bucket_safety_verified` | redirect | client | n/a | N/A (bearer) |
| GET  | `/admin/console/operations` | System admin | none | HTML | client | n/a | N/A (GET) |
| GET  | `/admin/console/operations.json` | System admin | none | JSON (`csrf_token`) | n/a | n/a | N/A (GET) |
| POST | `/admin/console/audit/export` | System admin | `audit_exported` | CSV/JSONL download — `seq,timestamp,kind,subject,client,reason,actor,diverges_from_payload` (RFC 188 Phase 2, D5: `diverges_from_payload` appended last, a surface-contract change; `subject`/`client`/`reason`/`actor` come from the row's payload, not the indexed columns, D1). `diverges_from_payload` is `clean`, `diverges` or `payload_unreadable` (G1 ruling Change 1) — unquoted in CSV, a quoted string in JSONL | n/a | n/a | required |
| GET | `/admin/console/audit` | System admin | `admin_console_viewed` | `ConsoleAudit` (RFC 131 §0 slice 1) | client | n/a | N/A (GET) |
| GET | `/admin/console/audit.json` | System admin | none | JSON (`entries` — display fields from the payload, RFC 188 Phase 2 D1, each entry carries `diverges_from_payload`: `"clean"`, `"diverges"` or `"payload_unreadable"`, G1 ruling Change 1 — `csrf_token`, `older_cursor`, `has_newer`, `export_max_rows` — the deployment's actual export cap, 0.110.0-signals-get-readers F-5, same number `resolve_max_rows` serves the export route) | n/a | n/a | N/A (GET) |
| GET | `/admin/console/audit/chain` | System admin | `admin_console_viewed` | `ConsoleAuditChain` (RFC 131 §0 slice 2) | client | n/a | N/A (GET) |
| GET | `/admin/console/audit/chain.json` | System admin | none | JSON (`AuditChainStatus` fields + `csrf_token`) | n/a | n/a | N/A (GET) |
| POST | `/admin/console/audit/chain/verify` | System admin | `admin_audit_chain_verified` | redirect | client | n/a | required |
| POST | `/admin/console/audit/chain/acknowledge` | System admin | `admin_audit_chain_alarm_acknowledged` (`class=chain`) or `admin_audit_column_divergence_acknowledged` (`class=columns`) (RFC 188 Phase 1) | redirect | client | n/a | required |
| GET | `/admin/console/config` | System admin | none | placeholder — RFC 161 | client | n/a | N/A (GET) |
| POST | `/admin/console/config/:bucket/preview` | System admin (bearer) | none | JSON | n/a | n/a | N/A (bearer) |
| POST | `/admin/console/config/:bucket/apply` | System admin (bearer) | `admin_bucket_safety_changed` | JSON | n/a | n/a | N/A (bearer) |
| POST | `/admin/t/:slug/invitations` | Tenant admin | `invitation_issued` | redirect | client | n/a | required |
| GET  | `/admin/t/:slug/invitations` | Tenant admin | none | HTML | client | n/a | N/A (GET) |
| GET  | `/admin/t/:slug/invitations.json` | Tenant admin | none | JSON (`csrf_token`, `invitations`) | n/a | n/a | N/A (GET) |
| POST | `/admin/t/:slug/invitations/:id/revoke` | Tenant admin | `invitation_revoked` | redirect | client | n/a | required |
| GET  | `/accept-invite` | public (invite link) | none | HTML | server | n/a | N/A (GET) |
| POST | `/accept-invite` | public (invite link) | none | HTML | server | n/a | N/A (no ambient credential, no state change) |
| POST | `/me/security/delete-account` | authenticated user | `deletion_requested` | JSON (`scheduled_at`) | n/a | n/a | required (Content-Type) |
| POST | `/me/security/delete-account/request` | authenticated user | `deletion_requested` | redirect | client | n/a | required |
| POST | `/me/security/delete-account/cancel` | authenticated user | `deletion_cancelled` | redirect | client | n/a | required |
| GET  | `/admin/t/:slug/deletion-requests` | Tenant admin | none | HTML | server | `tenant_admin::tests::deletion_requests_page_renders_the_real_csrf_token` | N/A (GET) |
| POST | `/admin/t/:slug/deletion-requests/:id/cancel` | Tenant admin with `user:delete` | `deletion_cancelled` | redirect | client | n/a | required |
| POST | `/admin/t/:slug/deletion-requests/:id/execute` | Tenant admin with `user:delete` | `deletion_executed` | redirect | client | n/a | required |
| GET | `/admin/console/alerts` | System admin | none | placeholder — RFC 161 | client | n/a | N/A (GET) |
| POST | `/admin/console/thresholds/:name` | System admin (bearer) | `admin_threshold_updated` | JSON | n/a | n/a | N/A (bearer) |
| GET | `/admin/console/config/:bucket/edit` | System admin | none | edit form | server | n/a | N/A (GET) |
| POST | `/admin/console/config/:bucket/edit` | System admin | `admin_bucket_safety_changed` | redirect | client | n/a | required |
| GET | `/admin/console/tokens` | System admin | none | placeholder — no list renders; RFC 161 | client | n/a | N/A (GET) |
| GET | `/admin/console/tokens.json` | System admin | none | JSON (`csrf_token`) | n/a | n/a | N/A (GET) |
| GET | `/admin/console/tokens/new` | System admin | none | new-token form | server | n/a | N/A (GET) |
| POST | `/admin/console/tokens` | System admin | `admin_token_created` | page showing the token once | client | n/a | required |
| POST | `/admin/console/tokens/:id/disable` | System admin (bearer) | `admin_token_disabled` | redirect | client | n/a | N/A (bearer) |
| GET | `/admin/console/clients` | System admin | none | `ConsoleClients` (RFC 141 cycle 2) | client | n/a | N/A (GET) |
| GET | `/admin/console/clients.json` | System admin | none | JSON (`clients`, `csrf_token`) | n/a | n/a | N/A (GET) |
| POST | `/admin/console/clients` | System admin | `admin_client_created` | JSON | n/a | n/a | required (header token) |
| POST | `/admin/console/clients/:id` | System admin | `admin_client_updated` (+ `oidc_client_audience_changed` if `audience` changed) | JSON | n/a | n/a | required (header token) |
| POST | `/admin/console/clients/:id/rotate-secret` | System admin | `admin_client_secret_rotated` | JSON | n/a | n/a | required (header token) |
| POST | `/admin/console/clients/:id/delete` | System admin | `admin_client_deleted` | JSON | n/a | n/a | required (header token) |

## Admin — system tenancy console (`/admin/tenancy`)

| Method | Path | Actor | Audit kind | View / template | Rendering | Rendering test | CSRF |
|---|---|---|---|---|---|---|---|
| GET | `/admin/tenancy` | System admin | none | tenancy overview | client | n/a | N/A (GET) |
| GET | `/admin/tenancy.json` | System admin | none | JSON (`tenant_count`) | n/a | n/a | N/A (GET) |
| POST | `/admin/tenancy/tenants/:id/suspend` | System admin | `tenant_status_changed` | redirect | client | n/a | N/A (SameSite=Strict) |
| POST | `/admin/tenancy/tenants/:id/restore` | System admin | `tenant_status_changed` | redirect | client | n/a | N/A (SameSite=Strict) |
| GET | `/admin/tenancy/tenants` | System admin | none | tenant list | client | n/a | N/A (GET) |
| GET | `/admin/tenancy/tenants.json` | System admin | none | JSON (`tenants`) | n/a | n/a | N/A (GET) |
| GET | `/admin/tenancy/tenants/:tid` | System admin | none | tenant detail | client | n/a | N/A (GET) |
| GET | `/admin/tenancy/tenants/:tid/detail.json` | System admin | none | JSON (`csrf_token`) | n/a | n/a | N/A (GET) |
| GET | `/admin/tenancy/tenants/:tid/subscription/history` | System admin | none | subscription history | server | `tenancy_console::tests::rfc145_cycle3::subscription_history_page_renders_the_real_page` | N/A (GET) |
| GET | `/admin/tenancy/organizations/:oid` | System admin | none | org detail | server | `tenancy_console::tests::rfc145_cycle3::organization_detail_page_renders_the_real_page` | N/A (GET) |
| GET | `/admin/tenancy/users/:uid/role_assignments` | System admin | none | role assignments | server | `tenancy_console::tests::rfc145_cycle3::user_role_assignments_page_renders_the_real_page` | N/A (GET) |
| GET | `/admin/tenancy/tenants/new` | System admin | none | new-tenant form | server | `tenancy_console::tests::rfc145_cycle3::tenant_create_form_renders_the_real_page` | N/A (GET) |
| POST | `/admin/tenancy/tenants/new` | System admin | `tenant_created` (+ `user_tenant_assigned` when the owner's home tenant was the default, RFC 158) | redirect | client | n/a | required |
| GET | `/admin/tenancy/tenants/:tid/status` | System admin | none | status form | server | `tenancy_console::tests::rfc145_cycle3::tenant_set_status_form_renders_the_real_page` | N/A (GET) |
| POST | `/admin/tenancy/tenants/:tid/status` | System admin | `tenant_status_changed` | redirect | client | n/a | required |
| GET | `/admin/tenancy/tenants/:tid/organizations/new` | System admin | none | new-org form | server | `tenancy_console::tests::rfc145_cycle3::organization_create_form_renders_the_real_page` | N/A (GET) |
| POST | `/admin/tenancy/tenants/:tid/organizations/new` | System admin | `organization_created` | redirect | client | n/a | required |
| GET | `/admin/tenancy/organizations/:oid/status` | System admin | none | status form | server | `tenancy_console::tests::rfc145_cycle3::organization_set_status_form_renders_the_real_page` | N/A (GET) |
| POST | `/admin/tenancy/organizations/:oid/status` | System admin | `organization_status_changed` | redirect | client | n/a | required |
| GET | `/admin/tenancy/tenants/:tid/groups/new` | System admin | none | new-group form | server | `tenancy_console::tests::rfc145_cycle3::group_create_for_tenant_renders_the_real_page` | N/A (GET) |
| POST | `/admin/tenancy/tenants/:tid/groups/new` | System admin | `group_created` | redirect | client | n/a | required |
| GET | `/admin/tenancy/organizations/:oid/groups/new` | System admin | none | new-group form | server | `tenancy_console::tests::rfc145_cycle3::group_create_for_organization_renders_the_real_page` | N/A (GET) |
| POST | `/admin/tenancy/organizations/:oid/groups/new` | System admin | `group_created` | redirect | client | n/a | required |
| GET | `/admin/tenancy/groups/:gid/delete` | System admin | none | delete confirm | server | `tenancy_console::tests::rfc145_cycle3::group_delete_confirm_page_renders_the_real_page` | N/A (GET) |
| POST | `/admin/tenancy/groups/:gid/delete` | System admin | `group_deleted` | redirect | client | n/a | required |
| GET | `/admin/tenancy/tenants/:tid/subscription/plan` | System admin | none | plan form | server | `tenancy_console::tests::rfc145_cycle3::subscription_set_plan_form_renders_the_real_page` | N/A (GET) |
| POST | `/admin/tenancy/tenants/:tid/subscription/plan` | System admin | `subscription_plan_changed` | redirect | client | n/a | required |
| GET | `/admin/tenancy/tenants/:tid/subscription/status` | System admin | none | status form | server | `tenancy_console::tests::rfc145_cycle3::subscription_set_status_form_renders_the_real_page` | N/A (GET) |
| POST | `/admin/tenancy/tenants/:tid/subscription/status` | System admin | `subscription_status_changed` | redirect | client | n/a | required |
| GET | `/admin/tenancy/tenants/:tid/memberships/new` | System admin | none | add-member form | server | `tenancy_console::tests::rfc145_cycle3::membership_add_for_tenant_renders_the_real_page` | N/A (GET) |
| POST | `/admin/tenancy/tenants/:tid/memberships/new` | System admin | `membership_added` | redirect | client | n/a | required |
| GET | `/admin/tenancy/tenants/:tid/memberships/:uid/delete` | System admin | none | remove-member confirm | server | `tenancy_console::tests::rfc145_cycle3::membership_remove_for_tenant_renders_the_real_page` | N/A (GET) |
| POST | `/admin/tenancy/tenants/:tid/memberships/:uid/delete` | System admin | `membership_removed` | redirect | client | n/a | required |
| GET | `/admin/tenancy/organizations/:oid/memberships/new` | System admin | none | add-member form | server | `tenancy_console::tests::rfc145_cycle3::membership_add_for_organization_renders_the_real_page` | N/A (GET) |
| POST | `/admin/tenancy/organizations/:oid/memberships/new` | System admin | `membership_added` | redirect | client | n/a | required |
| GET | `/admin/tenancy/organizations/:oid/memberships/:uid/delete` | System admin | none | remove confirm | server | `tenancy_console::tests::rfc145_cycle3::membership_remove_for_organization_renders_the_real_page` | N/A (GET) |
| POST | `/admin/tenancy/organizations/:oid/memberships/:uid/delete` | System admin | `membership_removed` | redirect | client | n/a | required |
| GET | `/admin/tenancy/groups/:gid/memberships/new` | System admin | none | add-member form | server | `tenancy_console::tests::rfc145_cycle3::membership_add_for_group_renders_the_real_page` | N/A (GET) |
| POST | `/admin/tenancy/groups/:gid/memberships/new` | System admin | `membership_added` | redirect | client | n/a | required |
| GET | `/admin/tenancy/groups/:gid/memberships/:uid/delete` | System admin | none | remove confirm | server | `tenancy_console::tests::rfc145_cycle3::membership_remove_for_group_renders_the_real_page` | N/A (GET) |
| POST | `/admin/tenancy/groups/:gid/memberships/:uid/delete` | System admin | `membership_removed` | redirect | client | n/a | required |
| GET | `/admin/tenancy/users/:uid/role_assignments/new` | System admin | none | grant-role form | server | `tenancy_console::tests::rfc145_cycle3::role_assignment_create_form_renders_the_real_page` | N/A (GET) |
| POST | `/admin/tenancy/users/:uid/role_assignments/new` | System admin | `role_granted` | redirect | client | n/a | required |
| GET | `/admin/tenancy/role_assignments/:id/delete` | System admin | none | revoke confirm | server | `tenancy_console::tests::rfc145_cycle3::role_assignment_delete_confirm_page_renders_the_real_page` | N/A (GET) |
| POST | `/admin/tenancy/role_assignments/:id/delete` | System admin | `role_revoked` | redirect | client | n/a | required |
| GET | `/admin/tenancy/users/:uid/tokens/new` | System admin | none | mint-token form | server | `tenancy_console::tests::rfc145_cycle3::token_mint_form_renders_the_real_page` | N/A (GET) |
| POST | `/admin/tenancy/users/:uid/tokens/new` | System admin | `admin_token_created` | preview, then a page showing the token once | client | n/a | required |

**`POST .../tenants/:id/suspend` and `.../tenants/:id/restore` have no
caller.** Neither handler reads a form body, and no view in
`crates/frontend/src` posts to either path
(`cesauth_core::routes::tenant_suspend`/`tenant_restore` are referenced
nowhere outside their own definitions) — they are superseded by
`tenant_set_status.rs`'s preview/confirm flow. Their `N/A (SameSite=Strict)`
cells above are true, not unexamined: RFC 152 half B stage 1's review and RFC
166's census both record this as a third category — a registered route no
caller invokes — distinct from either gate's own blind spot (E4 passes
because the routes *are* registered; E5 cannot see them because a form
`POST` is not a `.json` fetch).

## Admin — tenant-admin console (`/admin/t/:slug`)

| Method | Path | Actor | Audit kind | View / template | Rendering | Rendering test | CSRF |
|---|---|---|---|---|---|---|---|
| GET | `/admin/t/:slug` | Tenant admin | none | tenant overview | client | n/a | N/A (GET) |
| GET | `/admin/t/:slug/detail.json` | Tenant admin | none | JSON (`tenant`, `counts`) | n/a | n/a | N/A (GET) |
| GET | `/admin/t/:slug/organizations` | Tenant admin | none | org list | client | n/a | N/A (GET) |
| GET | `/admin/t/:slug/organizations.json` | Tenant admin | none | JSON (`tenant`, `organizations`) | n/a | n/a | N/A (GET) |
| GET | `/admin/t/:slug/organizations/:oid` | Tenant admin | none | org detail | server | `tenant_admin::tests::rfc145_cycle2::organization_detail_page_renders_the_real_page` | N/A (GET) |
| GET | `/admin/t/:slug/users` | Tenant admin | none | user list | client | n/a | N/A (GET) |
| GET | `/admin/t/:slug/users.json` | Tenant admin | none | JSON (`tenant`, `users`) | n/a | n/a | N/A (GET) |
| GET | `/admin/t/:slug/users/:uid/role_assignments` | Tenant admin | none | role assignments | server | `tenant_admin::tests::rfc145_cycle2::role_assignments_page_renders_the_real_page` | N/A (GET) |
| GET | `/admin/t/:slug/subscription` | Tenant admin | none | subscription | client | n/a | N/A (GET) |
| GET | `/admin/t/:slug/subscription.json` | Tenant admin | none | JSON (`tenant`) | n/a | n/a | N/A (GET) |
| GET | `/admin/t/:slug/organizations/new` | Tenant admin | none | new-org form | client | n/a | N/A (GET) |
| GET | `/admin/t/:slug/organizations/new.json` | Tenant admin | none | JSON (`csrf_token`) | n/a | n/a | N/A (GET) |
| POST | `/admin/t/:slug/organizations/new` | Tenant admin | `organization_created` | redirect | client | n/a | required |
| GET | `/admin/t/:slug/organizations/:oid/status` | Tenant admin | none | status form | server | `tenant_admin::tests::rfc145_cycle2::organization_set_status_form_renders_the_real_page` | N/A (GET) |
| POST | `/admin/t/:slug/organizations/:oid/status` | Tenant admin | `organization_status_changed` | redirect | client | n/a | required |
| GET | `/admin/t/:slug/organizations/:oid/groups/new` | Tenant admin | none | new-group form | server | `tenant_admin::tests::rfc145_cycle2::group_create_form_renders_the_real_page` | N/A (GET) |
| GET | `/admin/t/:slug/organizations/:oid/groups/new.json` | Tenant admin | none | JSON (`csrf_token`) | n/a | n/a | N/A (GET) |
| POST | `/admin/t/:slug/organizations/:oid/groups/new` | Tenant admin | `group_created` | redirect | client | n/a | required |
| GET | `/admin/t/:slug/groups/:gid/delete` | Tenant admin | none | delete confirm | server | `tenant_admin::tests::rfc145_cycle2::group_delete_form_renders_the_real_page` | N/A (GET) |
| POST | `/admin/t/:slug/groups/:gid/delete` | Tenant admin | `group_deleted` | redirect | client | n/a | required |
| GET | `/admin/t/:slug/users/:uid/role_assignments/new` | Tenant admin | none | grant-role form | server | `tenant_admin::tests::rfc145_cycle2::role_assignment_grant_form_renders_the_real_page` | N/A (GET) |
| POST | `/admin/t/:slug/users/:uid/role_assignments/new` | Tenant admin | `role_granted` | redirect | client | n/a | required |
| GET | `/admin/t/:slug/role_assignments/:id/delete` | Tenant admin | none | revoke confirm | server | `tenant_admin::tests::rfc145_cycle2::role_assignment_revoke_form_renders_the_real_page` | N/A (GET) |
| POST | `/admin/t/:slug/role_assignments/:id/delete` | Tenant admin | `role_revoked` | redirect | client | n/a | required |
| GET | `/admin/t/:slug/memberships/new` | Tenant admin | none | add-member form | client | n/a | N/A (GET) |
| GET | `/admin/t/:slug/memberships/new.json` | Tenant admin | none | JSON (`csrf_token`) | n/a | n/a | N/A (GET) |
| POST | `/admin/t/:slug/memberships` | Tenant admin | `membership_added` | redirect | client | n/a | required |
| GET | `/admin/t/:slug/memberships/:uid/delete` | Tenant admin | none | remove confirm | server | `tenant_admin::tests::rfc145_cycle2::membership_remove_for_tenant_renders_the_real_page` | N/A (GET) |
| POST | `/admin/t/:slug/memberships/:uid/delete` | Tenant admin | `membership_removed` | redirect | client | n/a | required |
| GET | `/admin/t/:slug/organizations/:oid/memberships/new` | Tenant admin | none | add-member form | server | `tenant_admin::tests::rfc145_cycle2::membership_add_for_organization_renders_the_real_page` | N/A (GET) |
| POST | `/admin/t/:slug/organizations/:oid/memberships` | Tenant admin | `membership_added` | redirect | client | n/a | required |
| GET | `/admin/t/:slug/organizations/:oid/memberships/:uid/delete` | Tenant admin | none | remove confirm | server | `tenant_admin::tests::rfc145_cycle2::membership_remove_for_organization_renders_the_real_page` | N/A (GET) |
| POST | `/admin/t/:slug/organizations/:oid/memberships/:uid/delete` | Tenant admin | `membership_removed` | redirect | client | n/a | required |
| GET | `/admin/t/:slug/groups/:gid/memberships/new` | Tenant admin | none | add-member form | server | `tenant_admin::tests::rfc145_cycle2::membership_add_for_group_renders_the_real_page` | N/A (GET) |
| POST | `/admin/t/:slug/groups/:gid/memberships` | Tenant admin | `membership_added` | redirect | client | n/a | required |
| GET | `/admin/t/:slug/groups/:gid/memberships/:uid/delete` | Tenant admin | none | remove confirm | server | `tenant_admin::tests::rfc145_cycle2::membership_remove_for_group_renders_the_real_page` | N/A (GET) |
| POST | `/admin/t/:slug/groups/:gid/memberships/:uid/delete` | Tenant admin | `membership_removed` | redirect | client | n/a | required |

## REST API v1 (`/api/v1`)

| Method | Path | Actor | Audit kind | View / template | Rendering | Rendering test | CSRF |
|---|---|---|---|---|---|---|---|
| POST | `/api/v1/tenants` | System admin (bearer) | `tenant_created` (+ `user_tenant_assigned` when the owner's home tenant was the default, RFC 158) | JSON | n/a | n/a | N/A (bearer) |
| GET | `/api/v1/tenants` | System admin (bearer) | none | JSON | n/a | n/a | N/A (bearer) |
| GET | `/api/v1/tenants/:tid` | System admin (bearer) | none | JSON | n/a | n/a | N/A (bearer) |
| PATCH | `/api/v1/tenants/:tid` | System admin (bearer) | `tenant_updated` | JSON | n/a | n/a | N/A (bearer) |
| POST | `/api/v1/tenants/:tid/status` | System admin (bearer) | `tenant_status_changed` | JSON | n/a | n/a | N/A (bearer) |
| POST | `/api/v1/tenants/:tid/organizations` | System admin (bearer) | `organization_created` | JSON | n/a | n/a | N/A (bearer) |
| GET | `/api/v1/tenants/:tid/organizations` | System admin (bearer) | none | JSON | n/a | n/a | N/A (bearer) |
| GET | `/api/v1/tenants/:tid/organizations/:oid` | System admin (bearer) | none | JSON | n/a | n/a | N/A (bearer) |
| PATCH | `/api/v1/tenants/:tid/organizations/:oid` | System admin (bearer) | `organization_updated` | JSON | n/a | n/a | N/A (bearer) |
| POST | `/api/v1/tenants/:tid/organizations/:oid/status` | System admin (bearer) | `organization_status_changed` | JSON | n/a | n/a | N/A (bearer) |
| POST | `/api/v1/tenants/:tid/groups` | System admin (bearer) | `group_created` | JSON | n/a | n/a | N/A (bearer) |
| GET | `/api/v1/tenants/:tid/groups` | System admin (bearer) | none | JSON | n/a | n/a | N/A (bearer) |
| POST | `/api/v1/tenants/:tid/memberships` | System admin (bearer) | `membership_added` | JSON | n/a | n/a | N/A (bearer) |
| GET | `/api/v1/tenants/:tid/memberships` | System admin (bearer) | none | JSON | n/a | n/a | N/A (bearer) |
| POST | `/api/v1/organizations/:oid/memberships` | System admin (bearer) | `membership_added` | JSON | n/a | n/a | N/A (bearer) |
| GET | `/api/v1/organizations/:oid/memberships` | System admin (bearer) | none | JSON | n/a | n/a | N/A (bearer) |
| POST | `/api/v1/groups/:gid/memberships` | System admin (bearer) | `membership_added` | JSON | n/a | n/a | N/A (bearer) |
| GET | `/api/v1/groups/:gid/memberships` | System admin (bearer) | none | JSON | n/a | n/a | N/A (bearer) |
| POST | `/api/v1/role_assignments` | System admin (bearer) | `role_granted` | JSON | n/a | n/a | N/A (bearer) |
| GET | `/api/v1/users/:uid/role_assignments` | System admin (bearer) | none | JSON | n/a | n/a | N/A (bearer) |
| GET | `/api/v1/tenants/:tid/subscription` | System admin (bearer) | none | JSON | n/a | n/a | N/A (bearer) |
| POST | `/api/v1/tenants/:tid/subscription/plan` | System admin (bearer) | `subscription_plan_changed` | JSON | n/a | n/a | N/A (bearer) |
| POST | `/api/v1/tenants/:tid/subscription/status` | System admin (bearer) | `subscription_status_changed` | JSON | n/a | n/a | N/A (bearer) |
| GET | `/api/v1/tenants/:tid/subscription/history` | System admin (bearer) | none | JSON | n/a | n/a | N/A (bearer) |
| POST | `/api/v1/anonymous/begin` | Anonymous | `anonymous_created` | JSON | n/a | n/a | N/A (no ambient credential) |
| POST | `/api/v1/anonymous/promote` | Anonymous user | `anonymous_promoted` | JSON | n/a | n/a | N/A (bearer) |
| DELETE | `/api/v1/tenants/:tid/memberships/:uid` | System admin (bearer) | `membership_removed` | JSON | n/a | n/a | N/A (bearer) |
| DELETE | `/api/v1/organizations/:oid/memberships/:uid` | System admin (bearer) | `membership_removed` | JSON | n/a | n/a | N/A (bearer) |
| DELETE | `/api/v1/groups/:gid` | System admin (bearer) | `group_deleted` | JSON | n/a | n/a | N/A (bearer) |
| DELETE | `/api/v1/groups/:gid/memberships/:uid` | System admin (bearer) | `membership_removed` | JSON | n/a | n/a | N/A (bearer) |
| DELETE | `/api/v1/role_assignments/:id` | System admin (bearer) | `role_revoked` | JSON | n/a | n/a | N/A (bearer) |

## Dev-only routes (`/__dev`)

| Method | Path | Actor | Audit kind | View / template | Rendering | Rendering test | CSRF |
|---|---|---|---|---|---|---|---|
| POST | `/__dev/stage-auth-code/:handle` | Dev only | none | JSON | n/a | n/a | N/A (dev only) |
| GET | `/__dev/audit` | Dev only | none | audit browser | n/a | n/a | N/A (dev only) |

---

## Checklist for adding a new route

When adding a route to `crates/backend/src/lib.rs`, update this table with:

1. **Actor** — who makes this request (anonymous, end user, authenticated user, tenant admin, system admin, RS, RP)
2. **Audit kind** — the `EventKind` emitted on success (or "none" if the route never emits)
3. **View** — the template function or response type
4. **Rendering** — `server` | `client` | `n/a`, per [the view rendering policy](./view-rendering-policy.md). Q4 (machine-facing, renders nothing) is `n/a`; a pre-authentication or unrecoverable surface is `server`; everything else defaults to `client` if it renders through the Leptos shell, `server` if it renders real HTML directly
5. **Rendering test** — a reference to an existing or new test that pins the HTML/JSON shape
6. **CSRF** — "required", "N/A (GET)", "N/A (bearer)", "N/A (JSON)", etc.

The CI check will fail until this table has a row for the new route.
