# RFC 094 — Feature flag enforcement at route layer

> **2026-12-30 — released, but incomplete.** `is_feature_enabled` still has no caller, so plans switch nothing on or off.

**Status**: Implemented | **Tier**: Feature | **Target**: v0.65.0

`billing::is_feature_enabled` exists but is not called from worker routes.
Wire feature flag checks into tenant admin routes so Pro-only features
(e.g., advanced OIDC clients) return 402/403 for tenants on Trial plan.
