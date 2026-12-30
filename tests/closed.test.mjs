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

import assert from "node:assert/strict";
import test from "node:test";
import worker from "../worker.mjs";

const SIGN_IN = "https://wempos-forum.com/signin";
const closedEnv = {
  CLOSED: "true",
  get FORUM_DB() { throw new Error("a closed site must not touch the database"); },
};
const ask = (path, init, host = "accounts.wempos-forum.com") =>
  worker.fetch(new Request(`https://${host}${path}`, init), closedEnv, {});

test("closed: every page goes to the forum's sign-in, without caching", async () => {
  for (const [path, host] of [["/"], ["/?return=https://example.com"], ["/js/app.js"], ["/robots.txt"], ["/", "accounts.example.workers.dev"]]) {
    const response = await ask(path, undefined, host);
    assert.equal(response.status, 302, path);
    assert.equal(response.headers.get("Location"), SIGN_IN, path);
    assert.equal(response.headers.get("Cache-Control"), "no-store", path);
  }
});

test("closed: every API route answers 410 and says where to go", async () => {
  for (const path of ["/api/login", "/api/logout", "/api/register", "/api/sso/ticket", "/api/sso/redeem", "/api/password"]) {
    const response = await ask(path, { method: "POST", body: "{}" });
    assert.equal(response.status, 410, path);
    assert.deepEqual(await response.json(), {
      error: "Wempo Accounts is closed. Sign in on Wempo's Forum: wempos-forum.com/signin.",
    }, path);
  }
});

test("anything but CLOSED = \"true\" leaves the site open", async () => {
  const env = { CLOSED: "false", ASSETS: { fetch: async () => new Response("page") } };
  const response = await worker.fetch(new Request("https://accounts.wempos-forum.com/"), env, {});
  assert.equal(response.status, 200);
});
