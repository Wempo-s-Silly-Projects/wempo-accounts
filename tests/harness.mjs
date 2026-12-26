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

// Shared test harness (the fakeDb + pinned-SQL house style): a
// statement-routing fake D1, fake rate limiters, a canonical users row, and
// a dispatch helper that drives Accounts' worker entrypoint exactly as
// workerd would (same origin, real Response objects — no network).
import worker from "../worker.mjs";
import { nowSeconds, sha256Hex } from "../api/core/crypto.mjs";

const ORIGIN = "https://accounts.wempos-forum.com";

// fakeDb routes by SQL text; each route may answer `first` (a row read) or
// rely on the default run() result. Every statement that ever ran stays in
// `executed` so tests can PIN the SQL (the wa_-only / read-only-users
// discipline asserts against it).
export function fakeDb(routes) {
  const find = (sql) => routes.find((route) => route.test(sql));
  const executed = [];
  const db = {
    executed,
    prepare(sql) {
      const statement = { sql, bound: [] };
      statement.bind = (...values) => {
        statement.bound = values;
        return statement;
      };
      statement.first = async () => {
        executed.push({ sql, bound: statement.bound });
        const route = find(sql);
        return route && route.first ? await route.first(statement.bound, sql) : null;
      };
      statement.run = async () => {
        executed.push({ sql, bound: statement.bound });
        const route = find(sql);
        return route && route.run ? { meta: await route.run(statement.bound) } : { meta: { changes: 1 } };
      };
      statement.all = async () => {
        executed.push({ sql, bound: statement.bound });
        const route = find(sql);
        return route && route.all ? { results: await route.all(statement.bound) } : { results: [] };
      };
      return statement;
    },
    async batch(statements) {
      const results = [];
      for (const statement of statements) results.push(await statement.run());
      return results;
    },
  };
  return db;
}

// The WA_* limiter fakes: every limit() call is counted with its identity
// (the test pins who got throttled); `fail` answers { success: false }.
export function fakeLimiter(fail = false) {
  const calls = [];
  return {
    calls,
    async limit({ key }) {
      calls.push(key);
      return { success: !fail };
    },
  };
}

export function limiters(fails = {}) {
  const env = {};
  const fakes = {};
  for (const name of ["LOGIN", "REDEEM", "TOTP", "READ", "WRITE"]) {
    const fake = fakeLimiter(Boolean(fails[name.toLowerCase()]));
    env["WA_" + name + "_RATE_LIMITER"] = fake;
    fakes[name.toLowerCase()] = fake;
  }
  env.fakes = fakes;
  return env;
}

// The canonical forum users row (identity + 2FA columns ONLY — the login
// projection never selects a password column; test data mirrors that).
export function usersRow(overrides = {}) {
  return {
    id: 7,
    username: "wempos",
    username_key: "wempos",
    role: "moderator", // stored vocabulary — publicRole renders 'admin'
    totp_enabled: 0,
    totp_secret: null,
    auth_epoch: 0,
    ...overrides,
  };
}

// Keep only the plain column names listed between SELECT and FROM.
export function projectRow(sql, row) {
  if (!row) return row;
  const match = /^SELECT\s+(.+?)\s+FROM\s/is.exec(String(sql));
  if (!match) return row;
  const names = match[1].split(",").map((name) => name.trim());
  if (names.some((name) => !/^[a-z_]+$/.test(name))) return row;
  return Object.fromEntries(names.filter((name) => name in row).map((name) => [name, row[name]]));
}

// The users read routes: identity by username_key (honest projection: only
// the columns the SELECT names come back), the 2FA secret read, the session
// join, the active-ban probe (`banned` answers a row for that user id).
export function dbFor(user = usersRow(), sessionRow = null, { banned = false } = {}) {
  return fakeDb([
    { test: (sql) => sql.includes("FROM bans WHERE user_id = ?"),
      first: async (bound) => (banned && Number(bound[0]) === user.id ? { 1: 1 } : null) },
    { test: (sql) => sql.includes("FROM users WHERE username_key = ?"),
      first: async (bound, sql) => projectRow(sql, user) },
    { test: (sql) => sql.includes("SELECT totp_secret FROM users WHERE id = ?"),
      first: async (bound) => (Number(bound[0]) === user.id && Number(user.totp_enabled) === 1 ?
        { totp_secret: user.totp_secret } : null) },
    { test: (sql) => sql.includes("FROM users WHERE id = ? LIMIT 1"),
      first: async (bound) => (Number(bound[0]) === user.id ? user : null) },
    { test: (sql) => sql.includes("FROM wa_sso_sessions s LEFT JOIN users u"),
      first: async () => sessionRow },
  ]);
}

export function registerRequest(body, overrides = {}) {
  return new Request(ORIGIN + "/api/register", {
    method: "POST",
    headers: { "Content-Type": "application/json", Origin: ORIGIN, ...overrides },
    body: JSON.stringify(body),
  });
}

export function loginRequest(body, overrides = {}) {
  return new Request(ORIGIN + "/api/login", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Origin: ORIGIN,
      ...overrides,
    },
    body: JSON.stringify(body),
  });
}

export async function dispatch(request, env) {
  return worker.fetch(request, env, undefined);
}

// A fake test key (never a real secret): at least 32 characters.
export const RELAY_KEY = "lab-key-accounts-0000000000000000000000";

// The FORUM_RELAY binding fake (the forum's SignInRelay entrypoint): canned
// answers for /password-verify (`verify` false → { valid: false }),
// /totp-verify (`totp`), and /sessions-end (`revokeAll` sessions ended).
// `fail` throws like an unreachable forum; `imposter` answers a valid
// password with the wrong user; `revokeRefuse` answers 403. A wrong
// X-Relay-Key answers 403, like the real entrypoint. Calls are recorded.
export function relayWorker({
  verify = true, totp = true, fail = false, imposter = false,
  revokeAll = 2, revokeRefuse = false, key = RELAY_KEY,
} = {}) {
  const calls = [];
  const answer = (body, status = 200) => new Response(JSON.stringify(body), {
    status, headers: { "Content-Type": "application/json" },
  });
  return {
    calls,
    key,
    async fetch(request) {
      const body = await request.clone().json();
      calls.push({ url: request.url, headers: request.headers, body });
      if (fail) throw new Error("edge down");
      if (request.headers.get("X-Relay-Key") !== key) return answer({ error: "refused" }, 403);
      const path = new URL(request.url).pathname;
      if (path === "/password-verify") {
        if (!verify) return answer({ valid: false });
        return answer(imposter
          ? { valid: true, user: { id: 99, username: "imposter" } }
          : { valid: true, user: { id: 7, username: "wempos" } });
      }
      if (path === "/totp-verify") return answer({ valid: totp });
      if (path === "/sessions-end") {
        if (revokeRefuse) return answer({ error: "refused" }, 403);
        return answer({ revoked: revokeAll });
      }
      return answer({ error: "Not found." }, 404);
    },
  };
}

export { ORIGIN, sha256Hex, nowSeconds };
