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

// TicketRedeem (the named entrypoint member sites call over service
// bindings): caller from ctx.props.caller plus that caller's own key, the
// ticket's site fixed by the caller, one-time + unexpired tickets, the live
// users row (ban, role, auth_epoch), and /status. A stateful fake ticket
// store makes replay/expiry/site checks real, not canned.
import test from "node:test";
import assert from "node:assert/strict";

import { TicketRedeem } from "../worker.mjs";
import { fakeDb, limiters, sha256Hex, usersRow } from "./harness.mjs";
import { nowSeconds } from "../api/core/crypto.mjs";
import { authorizeServiceCall, acceptedKeys, keyMatches } from "../api/core/service-keys.mjs";
import { SSO_TICKET_SITE_BY_CALLER } from "../constants.mjs";

// Obviously fake test keys, one per caller (>= 32 characters).
const KEYS = {
  forum: "lab-key-forum-redeem-00000000000000000000",
  "forum-beta": "lab-key-forumbeta-redeem-000000000000000",
  chat: "lab-key-chat-redeem-000000000000000000000",
  blog: "lab-key-blog-redeem-000000000000000000000",
};
const ENV_BY_CALLER = { forum: "REDEEM_KEYS_FORUM", "forum-beta": "REDEEM_KEYS_FORUM_BETA", chat: "REDEEM_KEYS_CHAT", blog: "REDEEM_KEYS_BLOG" };

function store({ users = [usersRow()], banned = [] } = {}) {
  const tickets = [];
  const db = fakeDb([
    {
      test: (sql) => sql.startsWith("UPDATE wa_login_tickets SET redeemed_at = ?, redeemed_by = ?"),
      run: async ([now, caller, codeHash, nowAgain, site]) => {
        const t = tickets.find((x) => x.code_hash === codeHash && x.redeemed_at === null &&
          x.expires_at > nowAgain && x.return_site === site);
        if (!t) return { changes: 0 };
        t.redeemed_at = now;
        t.redeemed_by = caller;
        return { changes: 1 };
      },
    },
    {
      test: (sql) => sql.includes("FROM wa_login_tickets t JOIN users u ON u.id = t.user_id"),
      first: async ([codeHash]) => {
        const t = tickets.find((x) => x.code_hash === codeHash);
        const u = t && users.find((x) => x.id === t.user_id);
        return u ? { id: u.id, username: u.username, role: u.role, auth_epoch: u.auth_epoch } : null;
      },
    },
    {
      test: (sql) => sql.includes("FROM users WHERE id = ? LIMIT 1"),
      first: async ([id]) => users.find((x) => x.id === Number(id)) || null,
    },
    {
      test: (sql) => sql.includes("FROM bans WHERE user_id = ? AND revoked_at IS NULL"),
      first: async ([id]) => (banned.includes(Number(id)) ? { 1: 1 } : null),
    },
  ]);
  return {
    db,
    tickets,
    async mint(site, { userId = 7, ttl = 60 } = {}) {
      const code = Buffer.from(crypto.getRandomValues(new Uint8Array(32))).toString("hex");
      tickets.push({ code_hash: await sha256Hex(code), user_id: userId, return_site: site,
        expires_at: nowSeconds() + ttl, redeemed_at: null, redeemed_by: null });
      return code;
    },
  };
}

function envWith(db, overrides = {}) {
  const env = { ...limiters(), FORUM_DB: db };
  for (const [caller, name] of Object.entries(ENV_BY_CALLER)) env[name] = KEYS[caller];
  return Object.assign(env, overrides);
}

function call(env, caller, path, body, { key = KEYS[caller], method = "POST", headers = {} } = {}) {
  const ctx = caller === undefined ? undefined : { props: { caller } };
  const reqHeaders = { "Content-Type": "application/json", ...headers };
  if (key !== null) reqHeaders["X-Redeem-Key"] = key;
  return TicketRedeem.fetch(new Request("https://accounts.internal" + path, {
    method, headers: reqHeaders, body: method === "POST" ? JSON.stringify(body) : undefined,
  }), env, ctx);
}

test("each caller redeems its own site's ticket once: identity + authEpoch, spent by that caller", async () => {
  for (const [caller, site] of Object.entries(SSO_TICKET_SITE_BY_CALLER)) {
    const s = store({ users: [usersRow({ auth_epoch: 4 })] });
    const code = await s.mint(site);
    const response = await call(envWith(s.db), caller, "/redeem", { code });
    assert.equal(response.status, 200, caller);
    assert.deepEqual(await response.json(), { userId: 7, username: "wempos", role: "admin", authEpoch: 4 });
    assert.equal(s.tickets[0].redeemed_by, caller, "the spender is the props caller");
  }
});

test("a blog ticket cannot be redeemed by the chat caller (and stays unspent for the blog)", async () => {
  const s = store();
  const code = await s.mint("https://blog.wempos-forum.com");
  const env = envWith(s.db);
  const wrong = await call(env, "chat", "/redeem", { code });
  assert.equal(wrong.status, 410);
  assert.equal(s.tickets[0].redeemed_at, null, "a wrong-site try never spends the ticket");
  // A header naming another site changes nothing: the site comes from props.
  const forged = await call(env, "chat", "/redeem", { code }, { headers: { "X-Relay-Worker": "wempos-blog" } });
  assert.equal(forged.status, 410);
  const right = await call(env, "blog", "/redeem", { code });
  assert.equal(right.status, 200);
});

test("a replayed ticket is refused", async () => {
  const s = store();
  const code = await s.mint("https://wempos-forum.com");
  const env = envWith(s.db);
  assert.equal((await call(env, "forum", "/redeem", { code })).status, 200);
  const again = await call(env, "forum", "/redeem", { code });
  assert.equal(again.status, 410);
  assert.deepEqual(await again.json(), { error: "This sign-in ticket is no longer valid. Please sign in again." });
});

test("an expired ticket is refused", async () => {
  const s = store();
  const code = await s.mint("https://wempos-forum.com", { ttl: -1 });
  assert.equal((await call(envWith(s.db), "forum", "/redeem", { code })).status, 410);
});

test("a banned user, or a role the caller's site does not take, gets no identity at redeem", async () => {
  const banned = store({ banned: [7] });
  const code = await banned.mint("https://wempos-forum.com");
  assert.equal((await call(envWith(banned.db), "forum", "/redeem", { code })).status, 410);

  const member = store({ users: [usersRow({ role: "member" })] });
  const chatCode = await member.mint("https://chat.wempos-forum.com");
  assert.equal((await call(envWith(member.db), "chat", "/redeem", { code: chatCode })).status, 410);
});

test("unknown, missing or forged callers are refused 403 before any storage question", async () => {
  const s = store();
  const code = await s.mint("https://wempos-forum.com");
  const env = envWith(s.db);
  for (const caller of [undefined, "", "accounts", "Forum", "wempos-forum", "__proto__", "constructor"]) {
    const response = await call(env, caller, "/redeem", { code }, { key: KEYS.forum });
    assert.equal(response.status, 403, String(caller));
    assert.ok((await response.json()).error);
  }
  const noProps = await TicketRedeem.fetch(new Request("https://accounts.internal/redeem", {
    method: "POST", headers: { "Content-Type": "application/json", "X-Redeem-Key": KEYS.forum },
    body: JSON.stringify({ code }),
  }), env, {});
  assert.equal(noProps.status, 403);
  assert.equal(s.db.executed.length, 0);
});

test("a wrong key, another caller's key, a missing key or a short key is refused 403", async () => {
  const s = store();
  const code = await s.mint("https://chat.wempos-forum.com");
  const env = envWith(s.db);
  for (const key of [KEYS.blog, KEYS.forum, null, "", KEYS.chat.slice(0, 31), KEYS.chat + "x", KEYS.chat.toUpperCase()]) {
    assert.equal((await call(env, "chat", "/redeem", { code }, { key })).status, 403, String(key));
  }
  // A short key in config is never accepted, even when presented exactly.
  const short = "lab-key-too-short-000000000000";
  const shortEnv = envWith(s.db, { REDEEM_KEYS_CHAT: short + " " + KEYS.chat });
  assert.equal((await call(shortEnv, "chat", "/redeem", { code }, { key: short })).status, 403);
  assert.equal(s.db.executed.length, 0, "no storage question rides a refused key");
  assert.equal(s.tickets[0].redeemed_at, null);
});

test("a missing or all-short key config answers 503", async () => {
  const s = store();
  for (const value of [undefined, "", "   ", "short-key short-key-2"]) {
    const env = envWith(s.db, { REDEEM_KEYS_BLOG: value });
    const response = await call(env, "blog", "/redeem", { code: "ab".repeat(32) });
    assert.equal(response.status, 503, JSON.stringify(value));
  }
  assert.equal(s.db.executed.length, 0);
});

test("rotation: old and new keys both work during the swap; the old one stops when dropped", async () => {
  const oldKey = "lab-key-blog-old-0000000000000000000000000";
  const newKey = "lab-key-blog-new-0000000000000000000000000";
  const s = store();
  const during = envWith(s.db, { REDEEM_KEYS_BLOG: oldKey + " " + newKey });
  for (const key of [oldKey, newKey]) {
    const code = await s.mint("https://blog.wempos-forum.com");
    assert.equal((await call(during, "blog", "/redeem", { code }, { key })).status, 200, key);
  }
  const after = envWith(s.db, { REDEEM_KEYS_BLOG: newKey });
  const code = await s.mint("https://blog.wempos-forum.com");
  assert.equal((await call(after, "blog", "/redeem", { code }, { key: oldKey })).status, 403);
  assert.equal((await call(after, "blog", "/redeem", { code }, { key: newKey })).status, 200);
});

test("unknown paths 404, non-POST 405, malformed code 400 before storage", async () => {
  const s = store();
  const env = envWith(s.db);
  assert.equal((await call(env, "forum", "/password-set", {})).status, 404);
  assert.equal((await call(env, "forum", "/api/sso/redeem", {})).status, 404);
  assert.equal((await call(env, "forum", "/redeem", null, { method: "GET" })).status, 405);
  for (const code of ["", "abc", "z".repeat(64), 123]) {
    assert.equal((await call(env, "forum", "/redeem", { code })).status, 400);
  }
  assert.equal(s.db.executed.length, 0);
});

test("/status answers role, ban state and authEpoch, or 404 gone", async () => {
  const s = store({ users: [usersRow({ auth_epoch: 9 })], banned: [7] });
  const env = envWith(s.db);
  const live = await call(env, "blog", "/status", { userId: 7 });
  assert.equal(live.status, 200);
  assert.deepEqual(await live.json(), { userId: 7, username: "wempos", role: "admin", banned: true, authEpoch: 9 });
  const ban = s.db.executed.find((e) => e.sql.includes("FROM bans"));
  assert.match(ban.sql, /revoked_at IS NULL AND \(expires_at IS NULL OR expires_at > \?\)/);

  const gone = await call(env, "chat", "/status", { userId: 404 });
  assert.equal(gone.status, 404);
  assert.deepEqual(await gone.json(), { gone: true });
  for (const userId of [0, -1, "x", 1.5, null]) {
    assert.equal((await call(env, "chat", "/status", { userId })).status, 400);
  }
});

test("the rate limit keys on the caller (per verb) and answers before storage", async () => {
  const s = store();
  const env = envWith(s.db);
  const code = await s.mint("https://blog.wempos-forum.com");
  await call(env, "blog", "/redeem", { code });
  await call(env, "blog", "/status", { userId: 7 });
  assert.deepEqual(env.fakes.redeem.calls, [
    await sha256Hex("redeem:caller:blog:/redeem"),
    await sha256Hex("redeem:caller:blog:/status"),
  ]);
  const throttled = envWith(s.db, { WA_REDEEM_RATE_LIMITER: { async limit() { return { success: false }; } } });
  const before = s.db.executed.length;
  assert.equal((await call(throttled, "blog", "/status", { userId: 7 })).status, 429);
  assert.equal(s.db.executed.length, before);
});

test("service-keys: out-of-scope paths are 403, and key helpers hold their rules", () => {
  const policy = {
    header: "X-Test-Key",
    paths: ["/a", "/b"],
    callers: { one: { keysEnv: "K_ONE", scopes: ["/a"] } },
  };
  const env = { K_ONE: KEYS.forum };
  const req = (key) => new Request("https://x.internal/b", { method: "POST", headers: { "X-Test-Key": key } });
  assert.throws(() => authorizeServiceCall(req(KEYS.forum), env, { props: { caller: "one" } }, "/b", policy),
    (e) => e.status === 403);
  assert.equal(authorizeServiceCall(req(KEYS.forum), env, { props: { caller: "one" } }, "/a", policy), "one");
  assert.throws(() => authorizeServiceCall(req(KEYS.forum), env, { props: { caller: "one" } }, "/zzz", policy),
    (e) => e.status === 404);
  assert.deepEqual(acceptedKeys("  " + KEYS.forum + "\n short " + KEYS.chat + " "), [KEYS.forum, KEYS.chat]);
  assert.equal(keyMatches(KEYS.chat, [KEYS.forum, KEYS.chat]), true);
  assert.equal(keyMatches("short", ["short"]), false);
});

test("the entrypoint module never reads a caller name from a header or the old shared token", async () => {
  const { readFileSync } = await import("node:fs");
  for (const file of ["../api/ticket-redeem.mjs", "../api/core/service-keys.mjs"]) {
    const source = readFileSync(new URL(file, import.meta.url), "utf8");
    assert.doesNotMatch(source, /X-Relay-Worker|X-Relay-Token|RELAY_TOKEN/, file);
  }
});
