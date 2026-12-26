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

// The release checks' read-only routes: the build stamp, the applied
// migrations and whether the forum accepts our relay token.
import test from "node:test";
import assert from "node:assert/strict";

import { dispatch, fakeDb, limiters, ORIGIN, relayWorker } from "./harness.mjs";

const TOKEN = "relay-test-token";
const RELAY_PATHS = ["password-verify", "password-set", "totp-verify", "session-revoke-all"].map((leg) => "/api/relay/" + leg);

function env(overrides = {}) {
  return { ...limiters(), FORUM_DB: fakeDb([]), FORUM_WORKER: forum(), RELAY_TOKEN: TOKEN, ...overrides };
}

// Like the forum's relay: an empty body is a 400, a made-up name a real "no".
// `broken` replaces the answer of one path.
function forum(broken = {}) {
  const requests = [];
  return {
    requests,
    async fetch(request) {
      requests.push(request.clone());
      const path = new URL(request.url).pathname;
      if (broken[path]) return new Response("{}", { status: broken[path] });
      const { username } = await request.json();
      if (!username) return new Response(JSON.stringify({ error: "what the forum said" }), { status: 400 });
      return new Response(JSON.stringify(broken.answer ?? { valid: false }), { status: 200 });
    },
  };
}

function answering(status) {
  const requests = [];
  return {
    requests,
    async fetch(request) {
      requests.push(request);
      return new Response(JSON.stringify({ error: "what the forum said" }), { status });
    },
  };
}

const get = (path, environment) => dispatch(new Request(ORIGIN + path), environment);

test("GET /api/version answers the version and the build stamp, without the database", async () => {
  const environment = env({ VERSION: "1.2.3", COMMIT_SHA: "abc1234" });
  const response = await get("/api/version", environment);
  assert.equal(response.status, 200);
  assert.equal(response.headers.get("Cache-Control"), "no-store");
  assert.deepEqual(await response.json(), { version: "1.2.3", commit: "abc1234" });
  assert.deepEqual(environment.FORUM_DB.executed, []);
});

test("a build without a stamp says so with an empty commit", async () => {
  assert.deepEqual(await (await get("/api/version", env())).json(), { version: "", commit: "" });
});

test("GET /api/version/schema lists the applied migrations by name", async () => {
  const names = ["0001_wa_sessions.sql", "0002_wa_session_ids.sql"];
  const db = fakeDb([{ test: (sql) => sql.includes("FROM d1_migrations"), all: async () => names.map((name) => ({ name })) }]);
  const response = await get("/api/version/schema", env({ FORUM_DB: db }));
  assert.deepEqual(await response.json(), { migrations: names });
  assert.deepEqual(db.executed.map(({ sql }) => sql), ["SELECT name FROM d1_migrations ORDER BY name"]);
});

test("GET /api/version/relay tries every relay call, and only one of them with a (made-up) name", async () => {
  const environment = env();
  const response = await get("/api/version/relay", environment);
  assert.equal(response.status, 200);
  assert.deepEqual(await response.json(), { relay: "ok" });
  const { requests } = environment.FORUM_WORKER;
  assert.ok(requests.every((asked) => asked.headers.get("X-Relay-Token") === TOKEN));
  const asked = await Promise.all(requests.map(async (request) => [new URL(request.url).pathname, await request.json()]));
  const empty = asked.filter(([, body]) => Object.keys(body).length === 0).map(([path]) => path);
  assert.deepEqual(empty.sort(), RELAY_PATHS.toSorted());
  const named = asked.filter(([, body]) => Object.keys(body).length > 0);
  assert.deepEqual(named.map(([path]) => path), ["/api/relay/password-verify"]);
  assert.match(named[0][1].username, /^zz_[0-9a-f]{20}$/);
  assert.deepEqual(environment.FORUM_DB.executed, []);
});

test("one broken relay call is enough, and so is an answer that isn't a plain no", async () => {
  for (const path of RELAY_PATHS) {
    for (const [status, code] of [[403, "relay_token_refused"], [404, "relay_forum_failing"], [500, "relay_forum_failing"]]) {
      const response = await get("/api/version/relay", env({ FORUM_WORKER: forum({ [path]: status }) }));
      assert.equal((await response.json()).code, code, `${path} ${status}`);
    }
  }
  for (const answer of [{ valid: true }, {}, "no"]) {
    const response = await get("/api/version/relay", env({ FORUM_WORKER: forum({ answer }) }));
    assert.equal(response.status, 503, JSON.stringify(answer));
  }
});

test("every way the relay can be broken has its own word, and none leaks the token or the forum's answer", async () => {
  const cases = [
    [{ RELAY_TOKEN: undefined }, "relay_token_missing"],
    [{ RELAY_TOKEN: "" }, "relay_token_missing"],
    [{ FORUM_WORKER: undefined }, "relay_binding_missing"],
    [{ FORUM_WORKER: answering(403) }, "relay_token_refused"],
    [{ FORUM_WORKER: answering(500) }, "relay_forum_failing"],
    [{ FORUM_WORKER: answering(503) }, "relay_forum_failing"],
    // An answer without credentials being checked is not a working relay.
    [{ FORUM_WORKER: answering(200) }, "relay_forum_failing"],
    [{ FORUM_WORKER: relayWorker({ fail: true }) }, "relay_forum_unreachable"],
  ];
  for (const [broken, code] of cases) {
    const response = await get("/api/version/relay", env(broken));
    assert.equal(response.status, 503, code);
    assert.deepEqual(await response.json(), { error: "Sign-in can't reach the forum.", code });
  }
});

test("the version routes only answer GET, and they are throttled like every read", async () => {
  for (const path of ["/api/version", "/api/version/schema", "/api/version/relay"]) {
    const posted = await dispatch(new Request(ORIGIN + path, { method: "POST" }), env());
    assert.equal(posted.status, 404, path);
    const throttled = env(limiters({ read: true }));
    assert.equal((await get(path, throttled)).status, 429, path);
    assert.equal(throttled.FORUM_WORKER.requests.length, 0, path);
  }
});
