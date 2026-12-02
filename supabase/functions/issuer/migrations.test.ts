// The limits and patterns written twice, once in lib.ts (the handlers check first) and once in supabase/migrations/
// (the SQL functions and table checks apply them again): this test reads the migrations as text, so a change on one
// side fails here until the other follows. The migrations already ran on a live project and are never edited; a change
// there is a new migration, which this test then has to read instead.
// Run: node --test supabase/functions/issuer/*.test.ts
// The SQL functions' semantics are checked on a real Postgres by supabase/tests/issuer_rules_test.sql (supabase test db).
import { test } from "node:test";
import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";

import {
  AGENT_PATTERN,
  ALL_DEVICES,
  MAX_DEVICES,
  MAX_LISTED_BY_REVOKE,
  MAX_LIVE_PASSES_PER_USER,
  MAX_REVOKED_IN_RECORD,
  SUB_BASE_MAX,
} from "./lib.ts";

const MIGRATIONS = new URL("../../migrations/", import.meta.url);

function migration(name: string): string {
  return readFileSync(new URL(name, MIGRATIONS), "utf8");
}

const ISSUER_SQL = migration("20261128215654_issuer.sql");
const LAB_MEMBERS_SQL = migration("20261201120000_issuer_lab_members.sql");
// issuer_grant and issuer_revoke_member as they run now; its revoke_and_next and issuer_import are replaced or dropped.
const RULES_ONLY_SQL = migration("20261201200000_issuer_rules_only.sql");
// issuer_add_device and issuer_upsert_device as they run now.
const RETIRED_KEYS_SQL = migration("20261202120000_issuer_retired_keys.sql");
// revoke_and_next as it runs now; the drops of import, the table requests and the unused functions.
const CLEANUP_SQL = migration("20261202180000_issuer_cleanup.sql");

/** The text after `<name> constant integer :=` in every function that declares the constant. */
function sqlConstants(sql: string, name: string): string[] {
  return [...sql.matchAll(new RegExp(`\\b${name} constant integer := ([^;]+);`, "g"))].map((match) => match[1].trim());
}

/** A constant's text as a number: digits, or digits multiplied ("31 * 86400"); anything else fails the test. */
function sqlNumber(text: string): number {
  assert.match(text, /^\d+( \* \d+)*$/, `the SQL constant ${JSON.stringify(text)} is not digits or their product`);
  return text.split(" * ").map(Number).reduce((product, factor) => product * factor, 1);
}

test("revoke_and_next and a narrowed rule stop at MAX_LISTED_BY_REVOKE listed (design §3.12.3)", () => {
  const now = sqlConstants(CLEANUP_SQL, "c_max_listed_by_revoke");
  assert.equal(now.length, 1, "c_max_listed_by_revoke is declared in *_issuer_cleanup.sql's revoke_and_next");
  // *_issuer_rules_only.sql declares it in issuer_revoke_member and in the revoke_and_next and issuer_import since
  // replaced or dropped.
  const rulesOnly = sqlConstants(RULES_ONLY_SQL, "c_max_listed_by_revoke");
  assert.equal(rulesOnly.length, 3, "c_max_listed_by_revoke is declared three times in *_issuer_rules_only.sql");
  for (const value of [...now, ...rulesOnly]) assert.equal(sqlNumber(value), MAX_LISTED_BY_REVOKE);
  assert.equal(MAX_LISTED_BY_REVOKE, 16);
});

test("issuer_revoke_member lets member remove list as many revoked passes as one owner record holds", () => {
  const values = sqlConstants(RULES_ONLY_SQL, "c_max_listed");
  assert.equal(values.length, 1, "c_max_listed is declared in issuer_revoke_member");
  assert.equal(sqlNumber(values[0]), MAX_REVOKED_IN_RECORD);
});

test("issuer_grant caps a user's live passes at 8, the places between the revokes' 16 and the record's 24", () => {
  const values = sqlConstants(RULES_ONLY_SQL, "c_max_live_passes");
  assert.equal(values.length, 1, "c_max_live_passes is declared in issuer_grant");
  assert.equal(sqlNumber(values[0]), MAX_LIVE_PASSES_PER_USER);
  assert.equal(MAX_LIVE_PASSES_PER_USER, MAX_REVOKED_IN_RECORD - MAX_LISTED_BY_REVOKE);
});

test("the approvals' functions are dropped, then their table; no other DROP TABLE without the owner's yes", () => {
  for (const name of ["issuer_request", "issuer_approve", "issuer_pending"]) {
    assert.match(RULES_ONLY_SQL, new RegExp(`^drop function public\\.${name}\\(`, "m"), name);
  }
  // The one table the owner said yes to dropping (unused since v0.9.0); every other drop of a table fails here.
  const allowed = new Map([["20261202180000_issuer_cleanup.sql", ["drop table public.requests;"]]]);
  const names = readdirSync(MIGRATIONS).filter((name) => name.endsWith(".sql")).sort();
  assert.ok(names.includes("20261202180000_issuer_cleanup.sql"), "the test reads the migrations directory");
  for (const name of names) {
    const drops = [...migration(name).matchAll(/^\s*drop table.*$/gim)].map((match) => match[0].trim().toLowerCase());
    assert.deepEqual(drops, allowed.get(name) ?? [], `the DROP TABLE statements of ${name}`);
  }
});

test("the cleanup drops import, the stubs and the one-shot backfill; revoke_and_next takes no p_by_owner", () => {
  for (
    const signature of [
      "issuer_import(uuid, bigint, bigint, jsonb, jsonb)",
      "revoke_and_next(text, uuid, boolean)",
      "retired_revoke_and_next(text, uuid, integer)",
      "retired_issuer_import(uuid, bigint, bigint, jsonb)",
      "issuer_retire_audited_keys()",
    ]
  ) {
    assert.ok(CLEANUP_SQL.includes(`\ndrop function public.${signature};\n`), signature);
  }
  assert.match(CLEANUP_SQL, /^create function public\.revoke_and_next\(p_jti text, p_by uuid\) returns jsonb$/m);
  const body = CLEANUP_SQL.split("create function public.revoke_and_next(p_jti text, p_by uuid)")[1].split("\n$$;")[0];
  assert.doesNotMatch(body, /p_by_owner|not_yours/);
  // The overload for the functions deployed before (v0.10.0, v0.11.0): only the owner, and only the new function.
  const overloadHead = "create function public.revoke_and_next(p_jti text, p_by uuid, p_by_owner boolean)";
  const overload = CLEANUP_SQL.split(overloadHead)[1].split("\n$$;")[0];
  assert.match(overload, /if p_by_owner is distinct from true then\n\s+raise exception/);
  assert.match(overload, /return public\.revoke_and_next\(p_jti, p_by\);/);
  for (const verb of ["revoke execute on function", "grant execute on function"]) {
    assert.match(
      CLEANUP_SQL,
      new RegExp(`^${verb} public\\.revoke_and_next\\(text, uuid\\), ` + "public\\.revoke_and_next\\(text, uuid, boolean\\)$", "m"),
      verb,
    );
  }
});

test("issuer_upsert_device and issuer_add_device register at most MAX_DEVICES, the most one pass names", () => {
  const values = sqlConstants(RULES_ONLY_SQL, "c_max_devices");
  assert.equal(values.length, 2, "c_max_devices is declared in issuer_upsert_device and in issuer_add_device");
  for (const value of values) assert.equal(sqlNumber(value), MAX_DEVICES);
});

test("the device functions of *_issuer_retired_keys.sql register at most MAX_DEVICES too", () => {
  const values = sqlConstants(RETIRED_KEYS_SQL, "c_max_devices");
  assert.equal(values.length, 2, "c_max_devices is declared in issuer_add_device and in issuer_upsert_device");
  for (const value of values) assert.equal(sqlNumber(value), MAX_DEVICES);
});

test("<rule sub>_<agent> fits the passes' sub check: a sub of 1-40 without _, an agent of AGENT_PATTERN", () => {
  assert.equal(AGENT_PATTERN.source, "^[A-Za-z0-9-]{1,23}$");
  assert.equal(AGENT_PATTERN.flags, "");
  assert.match(ISSUER_SQL, /sub text not null unique check \(sub ~ '\^\[A-Za-z0-9-\]\{1,40\}\$'\)/);
  assert.match(ISSUER_SQL, /sub text not null check \(sub ~ '\^\[A-Za-z0-9_-\]\{1,64\}\$'\)/);
  assert.ok(40 + "_".length + 23 <= 64);
});

test("a rule's devices {*} is the ALL_DEVICES of lib.ts, and a sub base leaves room for the suffix the SQL adds", () => {
  assert.match(LAB_MEMBERS_SQL, new RegExp(`devices = '\\{\\${ALL_DEVICES}\\}'::text\\[\\]`));
  assert.match(RULES_ONLY_SQL, new RegExp(`p_rule.devices = '\\{\\${ALL_DEVICES}\\}'::text\\[\\]`));
  // issuer_member_add appends "-<n>" to the base; the rules table takes a sub of at most 40 characters.
  assert.match(ISSUER_SQL, /sub text not null unique check \(sub ~ '\^\[A-Za-z0-9-\]\{1,40\}\$'\)/);
  assert.ok(SUB_BASE_MAX + "-9999".length <= 40);
});
