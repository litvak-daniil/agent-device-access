# 0012. The pass issuer is one Supabase project

Status: accepted by the owner on 2026-11-28 ([issuer design](../../docs/design/supabase-issuer.md), Status line);
amends 0010 (passes can come from the issuer). The wire contract v3 is unchanged.

## Context

1. In local mode the owner's Mac makes each user's key, so a bundle is a secret that travels; the owner key is
   online whenever the Mac is (issuer design §1; README, "Known limits" 1).
2. The owner wants nothing to run (decision 0001).
3. Supabase's free plan has Auth with TOTP, Postgres and Edge Functions; its limits:
   [`probes/supabase-capability.md`](../probes/supabase-capability.md).

## Options

1. OpenBao or HashiCorp Vault (Transit signs Ed25519).
2. Supabase: Auth, tables with row level security and no policies, one Edge Function holding the owner seed as a
   secret.
3. Supabase Vault for the seed.
4. A generic "sign these bytes" route, the CLI building every format in Go.
5. Cloudflare Workers.

## Decision

Option 2. The issuer is needed only to issue and revoke, never on the order path (issuer design §2, goal 6).

## Consequences

1. Whoever controls the Supabase project can sign any pass; its login and second factor become the owner key's
   protection (issuer design §5.1).
2. A paused project issues and revokes nothing; passes already issued keep working
   ([`load/supabase.md`](../load/supabase.md)).
3. The function reproduces Go's formats in TypeScript, checked by `vectors.json` (issuer design §3.6).

## Rejected alternatives

1. Option 1: a server to run; rejected by the owner (issuer design §4.1). Also Transit signs whatever bytes it is
   given, so per-user scope needs a small issuer in front anyway
   (`research/standards-key-binding-and-queue-2026-11-28.md`, "Vault-like issuers", inference 1). Revisit when
   (proposed here) the owner runs a server for other reasons.
2. Option 3: `vault.decrypted_secrets` decrypts for any SQL session (issuer design §4.2). Revisit never.
3. Option 4: a signing oracle for any admin session, and the rules could not see what a pass says (§4.3).
4. Option 5: Ed25519 documented, but login and database built by hand (§4.4). Revisit if the free hosted plan ends.

## Confirmation

Four live runs, I1 to I7, and I8 and I9 in runs 3 and 4 ([`probes/issuer-node-seam.md`](../probes/issuer-node-seam.md)).
