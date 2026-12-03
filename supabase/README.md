# supabase/

The hub of [`CONTRACT.md`](../CONTRACT.md) as a Supabase project:

1. [`migrations/`](migrations): the database, applied in name order. The `*_issuer*` files are v3's; they stay as they
   ran on live projects.
2. [`functions/hub/`](functions/hub): the Edge Function `hub`.
3. [`config.toml`](config.toml): the project's Auth settings and the function's `verify_jwt = false`.
4. [`tests/`](tests): `hub_test.sql` (pgTAP) and `hub_live.py` (every route, RPC and the doorbell on a local stack).

Setting up a project: [`docs/hub.md`](../docs/hub.md). The code of each part: [`ARCHITECTURE.md`](../ARCHITECTURE.md).
Running the tests: [`CONTRIBUTING.md`](../CONTRIBUTING.md#the-hub-on-a-local-supabase).
