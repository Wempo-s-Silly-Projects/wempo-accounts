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

// POST /api/register is gone: one sign-up path, the forum's own. The route
// answers 410 with the forum's sign-up link and writes nothing at all.
import test from "node:test";
import assert from "node:assert/strict";
import { existsSync } from "node:fs";

import { dbFor, dispatch, limiters, registerRequest, relayWorker, RELAY_KEY } from "./harness.mjs";

function env() {
  const relay = relayWorker();
  return { ...limiters(), FORUM_DB: dbFor(), RELAY_KEY, FORUM_RELAY: relay, relay };
}

test("register answers 410 with the forum sign-up link", async () => {
  const e = env();
  const response = await dispatch(registerRequest({ username: "newmember", password: "a-fine-12-char-pass" }), e);
  assert.equal(response.status, 410);
  const body = await response.json();
  assert.equal(body.signupUrl, "https://wempos-forum.com/signin");
  assert.match(body.error, /wempos-forum\.com\/signin/);
  assert.equal(response.headers.get("Set-Cookie"), null);
});

test("register creates no user row, no session, and makes no relay call", async () => {
  for (const extra of [{}, { inviteCode: "abc" }, { birthYear: 2015 }]) {
    const e = env();
    await dispatch(registerRequest({ username: "newmember", password: "a-fine-12-char-pass", ...extra }), e);
    const writes = e.FORUM_DB.executed.filter((x) => /^\s*(INSERT|UPDATE|DELETE)/i.test(x.sql));
    assert.deepEqual(writes, [], "nothing is written");
    assert.equal(e.relay.calls.length, 0, "the forum is never asked");
  }
});

test("the old register module and its limiter are gone", async () => {
  assert.equal(existsSync(new URL("../api/register.mjs", import.meta.url)), false);
  const { RATE_LIMIT_BINDINGS } = await import("../constants.mjs");
  assert.equal(RATE_LIMIT_BINDINGS.register, undefined);
  assert.equal(RATE_LIMIT_BINDINGS.password, undefined);
});
