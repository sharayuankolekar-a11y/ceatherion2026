# Local PostgreSQL 19 Compatibility Testing

This folder provides a **local-only** test harness for verifying CERTISHIELD SQL migrations (`001`–`005`) and [validate_schema_and_rls.sql](../validate_schema_and_rls.sql) against a locally installed **PostgreSQL 19** engine without modifying the production migration files or connecting to Supabase.

## Files
- [`000_local_supabase_shim.sql`](000_local_supabase_shim.sql) — Creates minimal local shims for Supabase's `extensions`, `auth` (`auth.users`, `auth.uid()`, `auth.role()`), `storage` (`storage.buckets`, `storage.objects`), and roles (`anon`, `authenticated`, `service_role`, `supabase_admin`). **Never run this against a real Supabase project.**
- [`run_pg19_tests.ps1`](run_pg19_tests.ps1) — Initializes a uniquely named temporary PostgreSQL 19 cluster (port `55432`), applies `000` + `001`–`005` explicitly, executes `validate_schema_and_rls.sql`, and removes only its own cluster after confirmed shutdown. It checks the required binaries and port first and uses bounded waits with per-run logs. Migration `006_certificate_assignment_hardening.sql` is currently empty; review it independently and add it explicitly to the harness when it contains SQL.

## Run Locally
```powershell
powershell -ExecutionPolicy Bypass -File d:\Ceatharion\database\tests\local\run_pg19_tests.ps1
```

## What Local PG19 Validates vs. What Remains Supabase-Only
- **Validated locally:** PostgreSQL 19 SQL syntax, all 13 tables, foreign keys, check constraints, partial unique indexes, trigger logic, RLS expression syntax and isolation semantics (under simulated JWT GUCs), `certishield_canonical_jsonb()`, `append_ledger_block()`, `grant_certificate_share()`, `rotate_issuer_key()`, `register_organization()`, and `REVOKE`/`GRANT` privilege checks.
- **Not genuinely validated locally (requires staging Supabase):** GoTrue `auth.users` exact schema & real JWT issuance, PostgREST HTTP/connection-pooler context (`authenticator`), real `storage-api` signed URLs & `supabase_storage_admin` ownership of `storage.objects`, and Express `server/` concurrent HTTP calls.
