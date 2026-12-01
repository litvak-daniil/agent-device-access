// The limits and patterns written twice, once in lib.ts (the handlers check first) and once in supabase/migrations/
// (the SQL functions and table checks apply them again): this test reads the migrations as text, so a change on one
// side fails here until the other follows. The migrations already ran on a live project and are never edited; a change
// there is a new migration, which this test then has to read instead.
// Run: node --test supabase/functions/issuer/*.test.ts
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

import {
  AGENT_PATTERN,
  ALL_DEVICES,
  IMPORT_EXP_AHEAD_S,
  MAX_LIVE_PASSES_PER_USER,
  MAX_REVOKED_IN_RECORD,
  SUB_BASE_MAX,
} from "./lib.ts";

function migration(name: string): string {
  return readFileSync(new URL(`../../migrations/${name}`, import.meta.url), "utf8");
}

const ISSUER_SQL = migration("20261128215654_issuer.sql");
const REVIEW_FIXES_SQL = migration("20261128225818_issuer_review_fixes.sql");
const LIVE_PASS_CAP_SQL = migration("20261130120000_issuer_live_pass_cap.sql");
const LAB_MEMBERS_SQL = migration("20261201120000_issuer_lab_members.sql");

/** The text after `<name> constant integer :=` in every function that declares the constant. */
function sqlConstants(sql: string, name: string): string[] {
  return [...sql.matchAll(new RegExp(`\\b${name} constant integer := ([^;]+);`, "g"))].map((match) => match[1].trim());
}

/** A constant's text as a number: digits, or digits multiplied ("31 * 86400"); anything else fails the test. */
function sqlNumber(text: string): number {
  assert.match(text, /^\d+( \* \d+)*$/, `the SQL constant ${JSON.stringify(text)} is not digits or their product`);
  return text.split(" * ").map(Number).reduce((product, factor) => product * factor, 1);
}

test("revoke_and_next and issuer_import list as many revoked passes as one owner record holds", () => {
  const values = sqlConstants(REVIEW_FIXES_SQL, "c_max_listed");
  assert.equal(values.length, 2, "c_max_listed is declared in revoke_and_next and in issuer_import");
  for (const value of values) assert.equal(sqlNumber(value), MAX_REVOKED_IN_RECORD);
});

test("revoke_and_next lets a user fill the list to 16, which leaves the owner 8 places (design §3.8.1)", () => {
  const values = sqlConstants(REVIEW_FIXES_SQL, "c_max_listed_by_users");
  assert.equal(values.length, 1, "c_max_listed_by_users is declared in revoke_and_next");
  assert.equal(sqlNumber(values[0]), 16);
  assert.equal(sqlNumber(values[0]), MAX_REVOKED_IN_RECORD - 8);
});

test("issuer_import takes an exp at most as far ahead as POST /import does", () => {
  const values = sqlConstants(REVIEW_FIXES_SQL, "c_max_exp_ahead_s");
  assert.equal(values.length, 1, "c_max_exp_ahead_s is declared in issuer_import");
  assert.equal(sqlNumber(values[0]), IMPORT_EXP_AHEAD_S);
});

test("the requests table checks an agent name with AGENT_PATTERN", () => {
  // Both are a POSIX bracket expression with a bound: Postgres `~` and a JavaScript RegExp read this text the same way.
  const checks = [...ISSUER_SQL.matchAll(/\bagent text check \(agent ~ '([^']*)'\)/g)].map((match) => match[1]);
  assert.deepEqual(checks, [AGENT_PATTERN.source]);
  assert.equal(AGENT_PATTERN.flags, "");
});

test("issuer_grant caps a user's live passes at the owner's reserve, so the owner can revoke all of one user's", () => {
  const values = sqlConstants(LIVE_PASS_CAP_SQL, "c_max_live_passes");
  assert.equal(values.length, 1, "c_max_live_passes is declared in issuer_grant");
  assert.equal(sqlNumber(values[0]), MAX_LIVE_PASSES_PER_USER);
  const usersListed = sqlNumber(sqlConstants(REVIEW_FIXES_SQL, "c_max_listed_by_users")[0]);
  assert.equal(MAX_LIVE_PASSES_PER_USER, MAX_REVOKED_IN_RECORD - usersListed);
});

test("issuer_member_remove lists as many revoked passes as one owner record holds", () => {
  const values = sqlConstants(LAB_MEMBERS_SQL, "c_max_listed");
  assert.equal(values.length, 1, "c_max_listed is declared in issuer_member_remove");
  assert.equal(sqlNumber(values[0]), MAX_REVOKED_IN_RECORD);
});

test("a rule's devices {*} is the ALL_DEVICES of lib.ts, and a sub base leaves room for the suffix the SQL adds", () => {
  assert.match(LAB_MEMBERS_SQL, new RegExp(`devices = '\\{\\${ALL_DEVICES}\\}'::text\\[\\]`));
  // issuer_member_add appends "-<n>" to the base; the rules table takes a sub of at most 40 characters.
  assert.match(ISSUER_SQL, /sub text not null unique check \(sub ~ '\^\[A-Za-z0-9-\]\{1,40\}\$'\)/);
  assert.ok(SUB_BASE_MAX + "-9999".length <= 40);
});
