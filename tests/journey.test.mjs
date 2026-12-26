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

// A member's whole journey on a real SQLite database: make an account, sign
// in, hop to a member site, change the password, manage sessions, sign out.
// The other test files answer each statement from a list, so SQL that asks
// for the wrong column or row still passes there. Here every statement runs
// against the real wa_ migrations. The forum's side of the relay is a small
// stand-in that keeps real (test-only) password hashes in the same database.
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import { DatabaseSync } from "node:sqlite";

import { dispatch, limiters, nowSeconds, ORIGIN, sha256Hex } from "./harness.mjs";
import { randomToken } from "../api/core/crypto.mjs";
import { base32Encode, totpAt } from "../api/core/totp.mjs";
import { resetFilterCacheForTests } from "../api/register.mjs";

// Made up fresh for every run.
const TOKEN = randomToken();
const PASSWORD = randomToken();
const NEW_PASSWORD = randomToken();
const TOTP_SECRET = base32Encode(crypto.getRandomValues(new Uint8Array(20)));
const FORUM = "https://wempos-forum.com";
const MIGRATIONS = new URL("../migrations/", import.meta.url);

// The columns of the forum's own tables that Accounts reads or writes, with
// the forum's constraints (its migrations 0001, 0002, 0026 and 0035).
const FORUM_TABLES = `
CREATE TABLE users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT NOT NULL,
  username_key TEXT NOT NULL UNIQUE,
  password_salt TEXT NOT NULL,
  password_hash TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT 'member' CHECK (role IN ('member', 'moderator', 'admin')),
  bio TEXT NOT NULL DEFAULT '',
  avatar_status TEXT, avatar_mime TEXT, avatar_updated_at INTEGER, avatar_version TEXT,
  created_at INTEGER NOT NULL,
  totp_secret TEXT,
  totp_enabled INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE site_settings (key TEXT PRIMARY KEY, value TEXT NOT NULL DEFAULT '', updated_at INTEGER NOT NULL);`;

function openDatabase() {
  const db = new DatabaseSync(":memory:");
  db.exec(FORUM_TABLES);
  for (const file of readdirSync(MIGRATIONS).filter((name) => name.endsWith(".sql")).sort()) {
    db.exec(readFileSync(new URL(file, MIGRATIONS), "utf8"));
  }
  return db;
}

// The part of D1's interface the worker uses, over node:sqlite.
function d1(db) {
  const statement = (sql, bound = []) => ({
    bind: (...values) => statement(sql, values),
    first: async () => db.prepare(sql).get(...bound) ?? null,
    all: async () => ({ results: db.prepare(sql).all(...bound) }),
    run: async () => {
      const { changes, lastInsertRowid } = db.prepare(sql).run(...bound);
      return { meta: { changes: Number(changes), last_row_id: Number(lastInsertRowid) } };
    },
  });
  return { prepare: (sql) => statement(sql) };
}

// The forum's relay routes, with the answers of its api/relay.ts.
function forumRelay(db, state) {
  const hash = (key, password) => sha256Hex(key + ":" + password);
  const byName = (name) => db.prepare("SELECT * FROM users WHERE username_key = ?").get(String(name).toLowerCase());
  const routes = new Map(Object.entries({
    "/api/relay/password-verify": async ({ username, password }) => {
      const user = byName(username);
      if (!user || user.password_hash !== await hash(user.username_key, password)) return { valid: false };
      return { valid: true, user: { id: user.id, username: user.username } };
    },
    "/api/relay/password-set": async ({ username, password }) => {
      const user = byName(username);
      if (!user) return null;
      db.prepare("UPDATE users SET password_hash = ? WHERE id = ?").run(await hash(user.username_key, password), user.id);
      return { changed: true, user: { id: user.id, username: user.username } };
    },
    "/api/relay/session-revoke-all": async () => ({ revoked: 0 }),
  }));
  return {
    async fetch(request) {
      if (state.down) throw new Error("forum down");
      if (request.headers.get("X-Relay-Token") !== TOKEN) return Response.json({ error: "relay refused." }, { status: 403 });
      const route = routes.get(new URL(request.url).pathname);
      if (!route) return Response.json({ error: "no such route." }, { status: 404 });
      const answer = await route(await request.json());
      return answer ? Response.json(answer) : Response.json({ error: "no such user." }, { status: 404 });
    },
  };
}

function site() {
  resetFilterCacheForTests();
  const db = openDatabase();
  const forum = { down: false };
  const env = { ...limiters(), FORUM_DB: d1(db), RELAY_TOKEN: TOKEN, FORUM_WORKER: forumRelay(db, forum) };
  return { db, env, forum };
}

// One browser: it keeps its cookie and CSRF token like the real page does.
function browser(env) {
  let cookie = "";
  let csrf = "";
  async function send(method, path, body) {
    const headers = { Origin: ORIGIN, "Content-Type": "application/json" };
    if (cookie) headers.Cookie = cookie;
    if (csrf) headers["X-CSRF-Token"] = csrf;
    const response = await dispatch(new Request(ORIGIN + path, {
      method, headers, body: body === undefined ? undefined : JSON.stringify(body),
    }), env);
    const set = response.headers.get("Set-Cookie");
    if (set) cookie = set.includes("Max-Age=0") ? "" : set.split(";")[0];
    const answer = response.status === 204 ? null : await response.json();
    if (answer?.csrfToken) csrf = answer.csrfToken;
    return { status: response.status, body: answer };
  }
  return {
    get: (path) => send("GET", path),
    post: (path, body = {}) => send("POST", path, body),
    copyOf(other) { [cookie, csrf] = other.jar(); return this; },
    jar: () => [cookie, csrf],
  };
}

async function member(env, username = "Journey_Member") {
  const page = browser(env);
  const made = await page.post("/api/register", { username, password: PASSWORD });
  assert.equal(made.status, 201);
  return { page, id: made.body.user.id };
}

const signIn = (env, username, password, totp) => {
  const page = browser(env);
  return page.post("/api/login", { username, password, totp }).then((answer) => ({ page, ...answer }));
};

function redeem(env, redirect, worker = "wempos-forum") {
  return dispatch(new Request(ORIGIN + "/api/sso/redeem", {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-Relay-Token": TOKEN, "X-Relay-Worker": worker },
    body: JSON.stringify({ code: new URL(redirect).searchParams.get("wt") }),
  }), env);
}

test("a new member gets their own account, is signed in at once, and can sign in again", async () => {
  const { env } = site();
  await member(env, "Someone_Else");
  const { page, id } = await member(env);

  const me = await page.get("/api/me");
  assert.equal(me.status, 200);
  assert.deepEqual(me.body.user, { id, username: "Journey_Member", role: "user", totpEnabled: false });

  const again = await signIn(env, "journey_member", PASSWORD);
  assert.equal(again.status, 200);
  assert.equal(again.body.user.id, id);
  assert.equal((await again.page.get("/api/me")).body.user.username, "Journey_Member");
});

test("a wrong password, an unknown name and a taken name are refused", async () => {
  const { env } = site();
  await member(env);

  const wrong = await signIn(env, "Journey_Member", "not-the-password");
  assert.equal(wrong.status, 401);
  assert.equal((await wrong.page.get("/api/me")).status, 401);
  assert.equal((await signIn(env, "Nobody_Here", PASSWORD)).status, 401);
  assert.equal((await browser(env).post("/api/register", { username: "JOURNEY_MEMBER", password: PASSWORD })).status, 409);
});

test("a name with a filtered word is refused and leaves no account", async () => {
  const { db, env } = site();
  db.prepare("INSERT INTO site_settings (key, value, updated_at) VALUES ('filtered_words', 'zorblax', 1)").run();

  assert.equal((await browser(env).post("/api/register", { username: "zorblax", password: PASSWORD })).status, 400);
  assert.equal(db.prepare("SELECT count(*) AS n FROM users").get().n, 0);
});

test("when the forum is down no half-made account stays behind, and the name works later", async () => {
  const { db, env, forum } = site();
  forum.down = true;
  assert.equal((await browser(env).post("/api/register", { username: "Journey_Member", password: PASSWORD })).status, 503);
  assert.equal(db.prepare("SELECT count(*) AS n FROM users").get().n, 0);

  forum.down = false;
  await member(env);
});

test("with 2FA on, the password alone never signs anyone in", async () => {
  const { db, env } = site();
  const { id } = await member(env);
  db.prepare("UPDATE users SET totp_enabled = 1, totp_secret = ? WHERE id = ?").run(TOTP_SECRET, id);
  const code = await totpAt(TOTP_SECRET, nowSeconds());
  const wrongCode = String((Number(code) + 1) % 1_000_000).padStart(6, "0");

  const asked = await signIn(env, "Journey_Member", PASSWORD);
  assert.deepEqual(asked.body, { totpRequired: true });
  assert.equal((await asked.page.get("/api/me")).status, 401);
  assert.equal((await signIn(env, "Journey_Member", PASSWORD, wrongCode)).status, 401);

  const signedIn = await signIn(env, "Journey_Member", PASSWORD, code);
  assert.equal(signedIn.status, 200);
  assert.equal((await signedIn.page.get("/api/me")).body.user.totpEnabled, true);
});

test("a sign-in ticket works once, only for its own site, and only for a minute", async () => {
  const { db, env } = site();
  await member(env, "Someone_Else");
  const { page, id } = await member(env);
  const ticket = async () => (await page.post("/api/sso/ticket", { return: FORUM })).body.redirect;

  const redirect = await ticket();
  assert.ok(redirect.startsWith(FORUM + "/?wt="));
  assert.equal((await redeem(env, redirect, "wempos-blog")).status, 410);
  const used = await redeem(env, redirect);
  assert.equal(used.status, 200);
  assert.deepEqual(await used.json(), { userId: id, username: "Journey_Member", role: "user" });
  assert.equal((await redeem(env, redirect)).status, 410);

  const late = await ticket();
  db.prepare("UPDATE wa_login_tickets SET expires_at = expires_at - 61 WHERE redeemed_at IS NULL").run();
  assert.equal((await redeem(env, late)).status, 410);
  assert.equal((await browser(env).post("/api/sso/ticket", { return: FORUM })).status, 401);
});

test("after a password change only the new password works", async () => {
  const { env } = site();
  const { page } = await member(env);
  const change = (currentPassword) => page.post("/api/password/change", { currentPassword, newPassword: NEW_PASSWORD });

  assert.equal((await change("not-the-password")).status, 403);
  assert.equal((await signIn(env, "Journey_Member", PASSWORD)).status, 200);
  assert.equal((await change(PASSWORD)).status, 200);
  assert.equal((await signIn(env, "Journey_Member", PASSWORD)).status, 401);
  assert.equal((await signIn(env, "Journey_Member", NEW_PASSWORD)).status, 200);
});

test("a member sees only their own sessions and can end one of them", async () => {
  const { env } = site();
  const stranger = await member(env, "Someone_Else");
  const { page } = await member(env);
  const phone = (await signIn(env, "Journey_Member", PASSWORD)).page;

  const { sessions } = (await page.get("/api/sessions")).body;
  assert.equal(sessions.length, 2);
  assert.equal(sessions.filter((session) => session.current).length, 1);
  const other = sessions.find((session) => !session.current).id;

  assert.equal((await stranger.page.post("/api/sessions/revoke", { sessionId: other })).status, 404);
  assert.equal((await phone.get("/api/me")).status, 200);
  assert.deepEqual((await page.post("/api/sessions/revoke", { sessionId: other })).body, { revoked: true, signedOut: false });
  assert.equal((await phone.get("/api/me")).status, 401);
  assert.equal((await page.get("/api/me")).status, 200);
});

test("signing out ends that session on the server, not just in the browser", async () => {
  const { env } = site();
  const { page } = await member(env);
  const phone = (await signIn(env, "Journey_Member", PASSWORD)).page;
  const stolen = browser(env).copyOf(page);

  assert.equal((await page.post("/api/logout")).status, 204);
  assert.equal((await stolen.get("/api/me")).status, 401);
  assert.equal((await phone.get("/api/me")).status, 200);
});

test("signing out everywhere ends every session and unused ticket, for that member only", async () => {
  const { env } = site();
  const stranger = await member(env, "Someone_Else");
  const { page } = await member(env);
  const phone = (await signIn(env, "Journey_Member", PASSWORD)).page;
  const stolen = browser(env).copyOf(page);
  const { redirect } = (await page.post("/api/sso/ticket", { return: FORUM })).body;

  const answer = await page.post("/api/sessions/revoke-all");
  assert.deepEqual(answer.body, { revoked: 2, sites: 0, tickets: 1, signedOut: true });
  assert.equal((await phone.get("/api/me")).status, 401);
  assert.equal((await stolen.get("/api/me")).status, 401);
  assert.equal((await redeem(env, redirect)).status, 410);
  assert.equal((await stranger.page.get("/api/me")).status, 200);
});

test("an expired session no longer counts and is cleaned up at the next sign-in", async () => {
  const { db, env } = site();
  const { page } = await member(env);
  db.prepare("UPDATE wa_sso_sessions SET expires_at = ?").run(nowSeconds() - 1);

  assert.equal((await page.get("/api/me")).status, 401);
  assert.equal((await signIn(env, "Journey_Member", PASSWORD)).status, 200);
  assert.equal(db.prepare("SELECT count(*) AS n FROM wa_sso_sessions").get().n, 1);
});
