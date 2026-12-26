// Copyright 2026 ItsWempo
//
// This file is part of Wempo Accounts.
//
// Wempo Accounts is free software: you can redistribute it and/or modify it
// under the terms of the GNU Affero General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful, but
// WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the
// GNU Affero General Public License along with this program.  If not,
// see <https://www.gnu.org/licenses/>

// The browser's sign-in hand-off route, POST /api/sso/ticket: same-origin,
// login-tier limiter, a live wa_sso_sessions session, the EXACT-MATCH
// origin allowlist, the live users row (ban + role per site), and one hashed
// 60-second ticket. The public /api/sso/redeem path is gone (404): member
// sites redeem through the TicketRedeem entrypoint (ticket-redeem.test.mjs).
import test from "node:test";
import assert from "node:assert/strict";

import { dispatch, fakeDb, ORIGIN, sha256Hex, limiters } from "./harness.mjs";
import { nowSeconds } from "../api/core/crypto.mjs";
import { SSO_RETURN_ALLOWLIST, SSO_SITE_ROLES, SSO_TICKET_SITE_BY_CALLER, SSO_TICKET_TTL_SECONDS } from "../constants.mjs";

const REDEEM_KEY = "lab-key-forum-redeem-00000000000000000000";

// The canonical ticket fixtures: the browser's cookie token (the session
// that mints tickets) and the wa_sso_sessions row it reads back through.
async function liveSession() {
  const token = Buffer.from(crypto.getRandomValues(new Uint8Array(32))).toString("base64url");
  const row = {
    token_hash: await sha256Hex(token),
    user_id: 7,
    csrf_token: "csrf-token-abcdefghijklmnopqrstuvwxyz0123",
    expires_at: Math.floor(Date.now() / 1000) + 3600,
    username: "wempos",
    role: "moderator",
    totp_enabled: 0,
    session_epoch: 0,
    user_epoch: 0,
  };
  return { row, headers: { Cookie: "wempo_account_session=" + token } };
}

function envForSession(sessionRow, { role = "moderator", banned = false } = {}) {
  const env = { ...limiters() };
  env.FORUM_DB = fakeDb([
    // The pinned session read (readSession): the expiry predicate is part of
    // the SQL, so the fake honors bound[1] — an expired row answers null.
    {
      test: (sql) => sql.includes("FROM wa_sso_sessions s LEFT JOIN users u"),
      first: async (bound) =>
        sessionRow && Number(sessionRow.expires_at) > Number(bound[1]) ? sessionRow : null,
    },
    { test: (sql) => sql.includes("SELECT role FROM users WHERE id = ?"),
      first: async () => (role === null ? null : { role }) },
    { test: (sql) => sql.includes("FROM bans WHERE user_id = ?"),
      first: async () => (banned ? { 1: 1 } : null) },
    { test: (sql) => sql.includes("INSERT INTO wa_login_tickets") },
    { test: (sql) => sql.includes("DELETE FROM wa_login_tickets") },
  ]);
  return env;
}

function ticketRequest(returnOrigin, overrides = {}) {
  return new Request(ORIGIN + "/api/sso/ticket", {
    method: "POST",
    headers: { "Content-Type": "application/json", Origin: ORIGIN, ...overrides },
    body: JSON.stringify({ return: returnOrigin }),
  });
}

// --- POST /api/sso/ticket (the browser's lane) ---------------------------------

test("a signed-in ticket mint: hashed 60-second row + the site's own ?wt= redirect", async () => {
  for (const returnOrigin of SSO_RETURN_ALLOWLIST) {
    const { row, headers } = await liveSession();
    const env = envForSession(row);
    const t0 = nowSeconds();
    const response = await dispatch(ticketRequest(returnOrigin, headers), env);

    assert.equal(response.status, 200);
    const { redirect } = await response.json();
    assert.ok(
      redirect.startsWith(returnOrigin + "/?wt="),
      "the redirect answers the SAME allowlisted origin with the code: " + redirect,
    );
    const code = new URL(redirect).searchParams.get("wt");
    assert.match(code, /^[0-9a-f]{64}$/, "the ticket code is 32 bytes of lowercase hex");

    // Exactly one INSERT — and it stores the HASH alone: the raw code never
    // rides any bound value, the row is the logged-in member's, the return
    // site is the exact allowlisted origin, and expiry is ≤60s past mint.
    const inserts = env.FORUM_DB.executed.filter((e) => e.sql.includes("INSERT INTO wa_login_tickets"));
    assert.equal(inserts.length, 1);
    assert.match(
      inserts[0].sql,
      /INSERT INTO wa_login_tickets \(code_hash, user_id, return_site, expires_at\) VALUES \(\?, \?, \?, \?\)/,
      "the stored form is code_hash — never a raw-column list",
    );
    assert.equal(inserts[0].bound[0], await sha256Hex(code), "the stored form IS the sha256 of the shown code");
    assert.equal(inserts[0].bound[1], 7, "the ticket belongs to the signed-in member");
    assert.equal(inserts[0].bound[2], returnOrigin, "the return site rides the row");
    const lifetime = Number(inserts[0].bound[3]) - t0;
    assert.ok(lifetime >= SSO_TICKET_TTL_SECONDS - 1 && lifetime <= SSO_TICKET_TTL_SECONDS + 1,
      "expiry remains within one second of the 60-second TTL at integer-second boundaries");
    assert.ok(inserts[0].bound.every((value) => value !== code), "the raw code is never stored");
    assert.ok(
      env.FORUM_DB.executed.some((e) => e.sql.startsWith("DELETE FROM wa_login_tickets WHERE expires_at <= ?")),
      "the expired-ticket sweep rides the mint",
    );
  }
});

test("no live session → the shared 401 (no cookie, and an EXPIRED row via the SQL's own predicate)", async () => {
  const ghost = await dispatch(ticketRequest(SSO_RETURN_ALLOWLIST[0]), envForSession(null));
  assert.equal(ghost.status, 401);
  assert.deepEqual(await ghost.json(), { error: "Please sign in to do that." });

  const { row, headers } = await liveSession();
  const expired = { ...row, expires_at: nowSeconds() - 1 };
  const expiredResponse = await dispatch(ticketRequest(SSO_RETURN_ALLOWLIST[0], headers), envForSession(expired));
  assert.equal(expiredResponse.status, 401, "the pinned read's expires_at predicate decides liveness");
  assert.ok(
    !envForSession(expired).FORUM_DB.executed.some((e) => e.sql.includes("INSERT INTO wa_login_tickets")),
    "no ticket mint ever rides a dead session",
  );
});

test("non-allowlisted returns are the shared 403 — the exact-match pin (suffix, path, case, scheme, contains near-misses)", async () => {
  const { row, headers } = await liveSession();
  const env = envForSession(row);
  // Each near-miss is what a looser predicate would admit: a subdomain-ish
  // suffix, a same-host path, a case fold, a plain/scheme downgrade, and a
  // query-soup that CONTAINS an allowlisted origin without EQUALING one.
  const nearMisses = [
    "https://wempos-forum.com.evil.example",
    "https://wempos-forum.com/",
    "HTTPS://WEMPOS-FORUM.COM",
    "http://wempos-forum.com",
    "https://wempos-forum.com.evil.example/?x=https://wempos-forum.com",
    "https://evil.example https://wempos-forum.com",
  ];
  for (const bad of nearMisses) {
    const response = await dispatch(ticketRequest(bad, headers), env);
    assert.equal(response.status, 403, "an off-allowlist origin never mints: " + bad);
    assert.deepEqual(await response.json(), { error: "This sign-in destination is not allowed." });
  }
  assert.equal(
    env.FORUM_DB.executed.filter((e) => e.sql.includes("INSERT INTO wa_login_tickets")).length,
    0,
    "no ticket row is ever written for a refused origin",
  );
});

test("the ticket route is the browser's flow: same-origin is a gate (missing or foreign Origin → 403)", async () => {
  const { row, headers } = await liveSession();
  const env = envForSession(row);
  for (const origin of [null, "https://else.example"]) {
    const headerBag = { ...headers, "Content-Type": "application/json" };
    if (origin) headerBag.Origin = origin;
    const response = await dispatch(
      new Request(ORIGIN + "/api/sso/ticket", {
        method: "POST",
        headers: headerBag,
        body: JSON.stringify({ return: "https://evil.example" }),
      }),
      env,
    );
    assert.equal(response.status, 403, "an unverifiable origin is refused, with and without the header");
    assert.equal(
      env.FORUM_DB.executed.filter((e) => e.sql.includes("INSERT INTO wa_login_tickets")).length,
      0,
      "no mint rides an unverifiable origin",
    );
  }
});

// --- POST /api/sso/redeem (the service-binding lane) ---------------------------

test("an actively banned account gets no ticket for any site", async () => {
  for (const returnOrigin of SSO_RETURN_ALLOWLIST) {
    const { row, headers } = await liveSession();
    const env = envForSession(row, { banned: true });
    const response = await dispatch(ticketRequest(returnOrigin, headers), env);
    assert.equal(response.status, 403);
    assert.match((await response.json()).error, /banned/);
    assert.equal(env.FORUM_DB.executed.filter((e) => e.sql.includes("INSERT INTO wa_login_tickets")).length, 0);
  }
});

test("the role is re-read at mint: a member gets forum tickets but not chat or blog tickets", async () => {
  for (const returnOrigin of SSO_RETURN_ALLOWLIST) {
    const { row, headers } = await liveSession();
    // The session snapshot says staff; the live row says member.
    const env = envForSession(row, { role: "member" });
    const response = await dispatch(ticketRequest(returnOrigin, headers), env);
    const staffOnly = SSO_SITE_ROLES[returnOrigin] !== null;
    assert.equal(response.status, staffOnly ? 403 : 200, returnOrigin);
    const read = env.FORUM_DB.executed.find((e) => e.sql.includes("SELECT role FROM users WHERE id = ?"));
    assert.equal(read.bound[0], 7, "the live row is read for the session's user");
  }
});

test("the public redeem path answers 404 even with a valid key and a valid caller name", async () => {
  const runs = [];
  const env = {
    ...limiters(),
    REDEEM_KEYS_FORUM: REDEEM_KEY,
    RELAY_TOKEN: REDEEM_KEY,
    FORUM_DB: fakeDb([{ test: () => true, run: async () => { runs.push(1); return { changes: 1 }; }, first: async () => ({ id: 7, username: "wempos", role: "member", auth_epoch: 0 }) }]),
  };
  for (const method of ["POST", "GET"]) {
    const response = await dispatch(new Request(ORIGIN + "/api/sso/redeem", {
      method,
      headers: {
        "Content-Type": "application/json",
        "X-Redeem-Key": REDEEM_KEY,
        "X-Relay-Token": REDEEM_KEY,
        "X-Relay-Worker": "wempos-forum",
      },
      body: method === "POST" ? JSON.stringify({ code: "ab".repeat(32) }) : undefined,
    }), env);
    assert.equal(response.status, 404);
  }
  assert.equal(env.FORUM_DB.executed.length, 0, "no storage question is asked");
  assert.equal(runs.length, 0);
});

test("source pin: tickets are stored hash-only; the browser module never redeems", async () => {
  const { readFileSync } = await import("node:fs");
  const source = readFileSync(new URL("../api/sso.mjs", import.meta.url), "utf8");
  assert.match(source, /INSERT INTO wa_login_tickets \(code_hash, user_id, return_site, expires_at\)/);
  assert.ok(source.includes("sha256Hex(code)"), "the storage key is built from the hash");
  assert.doesNotMatch(source, /`/, "no template literal — no interpolation can build SQL");
  assert.doesNotMatch(source, /(INSERT INTO|UPDATE|DELETE FROM)\s+users/i, "users is never written");
  assert.doesNotMatch(source, /X-Relay-Worker|X-Relay-Token|RELAY_TOKEN|redeemed_at = \?/);
  const writes = source.match(/(?:"(?:INSERT|UPDATE|DELETE)[^"]*")/g) || [];
  assert.equal(writes.length, 2, "one INSERT + one sweep DELETE, nothing else");
});

test("the allowlist constants: production and beta Forum origins plus Wempo Chat and Wempo's Blog, frozen, with the 60s ticket cap", async () => {
  assert.deepEqual([...SSO_RETURN_ALLOWLIST], [
    "https://wempos-forum.com",
    "https://beta.wempos-forum.com",
    "https://chat.wempos-forum.com",
    "https://blog.wempos-forum.com",
  ]);
  assert.ok(Object.isFrozen(SSO_RETURN_ALLOWLIST), "the allowlist cannot be mutated at runtime");
  assert.equal(SSO_TICKET_TTL_SECONDS, 60, "the ticket lifetime cap is 60 seconds");
});

test("the caller site map exactly covers the allowlist, one site per caller", () => {
  assert.deepEqual(Object.values(SSO_TICKET_SITE_BY_CALLER).sort(), [...SSO_RETURN_ALLOWLIST].sort());
  assert.deepEqual(Object.keys(SSO_TICKET_SITE_BY_CALLER).sort(), ["blog", "chat", "forum", "forum-beta"]);
  assert.ok(Object.isFrozen(SSO_TICKET_SITE_BY_CALLER));
  assert.deepEqual(Object.keys(SSO_SITE_ROLES).sort(), [...SSO_RETURN_ALLOWLIST].sort());
});
