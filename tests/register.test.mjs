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

// POST /api/register: new accounts are made on the forum, so this answers 410
// with where to go and touches nothing. Signing in is untouched (login tests).
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

import { dbFor, dispatch, limiters, registerRequest } from "./harness.mjs";

test("a sign-up here answers 410, says where to go, and makes nothing", async () => {
  const relayed = [];
  const env = { ...limiters(), FORUM_DB: dbFor(), RELAY_TOKEN: "relay-test-token",
    FORUM_WORKER: { fetch: async (request) => { relayed.push(request.url); return Response.json({ changed: true }); } } };
  const response = await dispatch(registerRequest({ username: "newmember", password: "x".repeat(12) }), env);
  assert.equal(response.status, 410);
  assert.equal((await response.json()).error, "New accounts are made on Wempo's Forum now. Go to wempos-forum.com/signin.");
  assert.equal(response.headers.get("Set-Cookie"), null, "no session");
  assert.deepEqual(env.FORUM_DB.executed, [], "no database work");
  assert.deepEqual(relayed, [], "no password set");
});

test("the page has no sign-up form and links to the forum's", () => {
  const page = readFileSync(new URL("../public/js/accounts.js", import.meta.url), "utf8");
  assert.doesNotMatch(page, /\/api\/register|Make Account|new-password.*username/);
  assert.ok(page.includes('href: "https://wempos-forum.com/signin"'));
});
