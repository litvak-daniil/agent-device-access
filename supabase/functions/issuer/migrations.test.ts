// The limits and patterns written twice, once in lib.ts (the handlers check first) and once in supabase/migrations/
// (the SQL functions and table checks apply them again): this test reads the migrations as text, so a change on one
// side fails here until the other follows. The migrations already ran on a live project and are never edited; a change
// there is a new migration, which this test then has to read instead.
// Run: node --test supabase/functions/issuer/*.test.ts
// The SQL functions' semantics are checked on a real Postgres by supabase/tests/issuer_rules_test.sql (supabase test db).
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

import {
  AGENT_PATTERN,
  ALL_DEVICES,
  IMPORT_EXP_AHEAD_S,
  MAX_DEVICES,
  MAX_LISTED_BY_REVOKE,
  MAX_LIVE_PASSES_PER_USER,
  MAX_REVOKED_IN_RECORD,
  SUB_BASE_MAX,
} from "./lib.ts";

function migration(name: string): string {
  return readFileSync(new URL(`../../migrations/${name}`, import.meta.url), "utf8");
}

const ISSUER_SQL = migration("20261128215654_issuer.sql");
const LAB_MEMBERS_SQL = migration("20261201120000_issuer_lab_members.sql");
// revoke_and_next, issuer_import, issuer_revoke_member and the device functions as they run now.
const RULES_ONLY_SQL = migration("20261201200000_issuer_rules_only.sql");
// issuer_rule_covers and issuer_grant as they run now.
const OWN_DEVICES_RELEASE_SQL = migration("20261202120000_issuer_own_devices_release.sql");

/** The text after `<name> constant integer :=` in every function that declares the constant. */
function sqlConstants(sql: string, name: string): string[] {
  return [...sql.matchAll(new RegExp(`\\b${name} constant integer := ([^;]+);`, "g"))].map((match) => match[1].trim());
}

/** A constant's text as a number: digits, or digits multiplied ("31 * 86400"); anything else fails the test. */
function sqlNumber(text: string): number {
  assert.match(text, /^\d+( \* \d+)*$/, `the SQL constant ${JSON.stringify(text)} is not digits or their product`);
  return text.split(" * ").map(Number).reduce((product, factor) => product * factor, 1);
}

test("revoke_and_next, issuer_import and a narrowed rule stop at MAX_LISTED_BY_REVOKE listed (design §3.12.3)", () => {
  const values = sqlConstants(RULES_ONLY_SQL, "c_max_listed_by_revoke");
  assert.equal(values.length, 3, "c_max_listed_by_revoke is declared in revoke_and_next, issuer_import, issuer_revoke_member");
  for (const value of values) assert.equal(sqlNumber(value), MAX_LISTED_BY_REVOKE);
  assert.equal(MAX_LISTED_BY_REVOKE, 16);
});

test("issuer_revoke_member lets member remove list as many revoked passes as one owner record holds", () => {
  const values = sqlConstants(RULES_ONLY_SQL, "c_max_listed");
  assert.equal(values.length, 1, "c_max_listed is declared in issuer_revoke_member");
  assert.equal(sqlNumber(values[0]), MAX_REVOKED_IN_RECORD);
});

test("issuer_grant caps a user's live passes at 8, the places between the revokes' 16 and the record's 24", () => {
  const values = sqlConstants(OWN_DEVICES_RELEASE_SQL, "c_max_live_passes");
  assert.equal(values.length, 1, "c_max_live_passes is declared in issuer_grant");
  assert.equal(sqlNumber(values[0]), MAX_LIVE_PASSES_PER_USER);
  assert.equal(MAX_LIVE_PASSES_PER_USER, MAX_REVOKED_IN_RECORD - MAX_LISTED_BY_REVOKE);
});

test("issuer_revoke_member and issuer_add_device as *_own_devices_release.sql replaces them keep their limits", () => {
  const limits: Array<[string, number]> = [
    ["c_max_listed", MAX_REVOKED_IN_RECORD],
    ["c_max_listed_by_revoke", MAX_LISTED_BY_REVOKE],
    ["c_max_devices", MAX_DEVICES],
  ];
  for (const [name, value] of limits) {
    const values = sqlConstants(OWN_DEVICES_RELEASE_SQL, name);
    assert.equal(values.length, 1, name);
    assert.equal(sqlNumber(values[0]), value, name);
  }
});

test("issuer_import takes an exp at most as far ahead as POST /import does", () => {
  const values = sqlConstants(RULES_ONLY_SQL, "c_max_exp_ahead_s");
  assert.equal(values.length, 1, "c_max_exp_ahead_s is declared in issuer_import");
  assert.equal(sqlNumber(values[0]), IMPORT_EXP_AHEAD_S);
});

test("the approvals' functions are dropped and the table requests is kept, unused: no DROP TABLE without the owner", () => {
  assert.doesNotMatch(RULES_ONLY_SQL, /^\s*drop table/im);
  for (const name of ["issuer_request", "issuer_approve", "issuer_pending"]) {
    assert.match(RULES_ONLY_SQL, new RegExp(`^drop function public\\.${name}\\(`, "m"), name);
  }
  assert.match(
    RULES_ONLY_SQL,
    /^comment on table public\.requests is 'unused since v0\.9\.0 \(approvals removed\); dropped in a later release';$/m,
  );
});

test("issuer_upsert_device and issuer_add_device register at most MAX_DEVICES, the most one pass names", () => {
  const values = sqlConstants(RULES_ONLY_SQL, "c_max_devices");
  assert.equal(values.length, 2, "c_max_devices is declared in issuer_upsert_device and in issuer_add_device");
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
  assert.match(OWN_DEVICES_RELEASE_SQL, new RegExp(`p_rule.devices = '\\{\\${ALL_DEVICES}\\}'::text\\[\\]`));
  // issuer_member_add appends "-<n>" to the base; the rules table takes a sub of at most 40 characters.
  assert.match(ISSUER_SQL, /sub text not null unique check \(sub ~ '\^\[A-Za-z0-9-\]\{1,40\}\$'\)/);
  assert.ok(SUB_BASE_MAX + "-9999".length <= 40);
});
