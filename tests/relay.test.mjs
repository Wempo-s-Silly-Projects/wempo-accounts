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

// Relay wiring tests (mock FORUM_RELAY binding): the credential relay
// client calls the forum's SignInRelay entrypoint ONLY through the service
// binding — POST https://relay.internal/<path>, X-Relay-Key = env.RELAY_KEY,
// JSON back — and answers null on every degraded path (no binding, no key,
// unreachable forum, non-2xx, bad JSON). There is no other network path.
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

import * as relay from "../api/relay.mjs";
import { relayVerify, relayTotpVerify, relayEndSessions } from "../api/relay.mjs";

const KEY = "lab-key-accounts-0000000000000000000000";

function mockBinding(responder) {
  const calls = [];
  return {
    calls,
    async fetch(request) {
      calls.push(request);
      return responder(request);
    },
  };
}

function jsonBinding(body, status = 200) {
  return mockBinding(() => new Response(JSON.stringify(body), { status }));
}

function envWith(binding) {
  return { RELAY_KEY: KEY, FORUM_RELAY: binding };
}

test("relayVerify calls the forum over the FORUM_RELAY binding with X-Relay-Key", async () => {
  const binding = jsonBinding({ valid: true, user: { id: 7, username: "wempos" } });
  const answer = await relayVerify(envWith(binding), "wempos", "letmein-please");
  assert.equal(answer.valid, true);
  assert.equal(binding.calls.length, 1, "exactly one subrequest");
  const request = binding.calls[0];
  const url = new URL(request.url);
  assert.equal(url.origin, "https://relay.internal");
  assert.equal(url.pathname, "/password-verify");
  assert.equal(request.method, "POST");
  assert.equal(request.headers.get("X-Relay-Key"), KEY);
  assert.equal(request.headers.get("X-Relay-Token"), null, "the old shared header is gone");
  assert.equal(request.headers.get("X-Relay-Worker"), null, "no caller name rides a header");
  assert.equal(request.headers.get("Content-Type"), "application/json");
  assert.deepEqual(await request.json(), { username: "wempos", password: "letmein-please" });
});

test("relayTotpVerify and relayEndSessions use the contract paths and bodies", async () => {
  const totp = jsonBinding({ valid: true });
  assert.deepEqual(await relayTotpVerify(envWith(totp), "7", "123456"), { valid: true });
  assert.equal(new URL(totp.calls[0].url).pathname, "/totp-verify");
  assert.deepEqual(await totp.calls[0].json(), { userId: 7, code: "123456" });

  const end = jsonBinding({ revoked: 3 });
  assert.deepEqual(await relayEndSessions(envWith(end), 7), { revoked: 3 });
  assert.equal(new URL(end.calls[0].url).pathname, "/sessions-end");
  assert.deepEqual(await end.calls[0].json(), { userId: 7 });
});

test("no binding means no call at all: the client never falls back to the internet", async () => {
  const realFetch = globalThis.fetch;
  let internetCalls = 0;
  globalThis.fetch = async () => {
    internetCalls += 1;
    return new Response(JSON.stringify({ valid: true }), { status: 200 });
  };
  try {
    for (const binding of [undefined, null, {}, { fetch: "nope" }]) {
      assert.equal(await relayVerify({ RELAY_KEY: KEY, FORUM_RELAY: binding }, "wempos", "x"), null);
    }
    // The old binding name does nothing either.
    const old = jsonBinding({ valid: true });
    assert.equal(await relayVerify({ RELAY_KEY: KEY, FORUM_WORKER: old }, "wempos", "x"), null);
    assert.equal(old.calls.length, 0);
  } finally {
    globalThis.fetch = realFetch;
  }
  assert.equal(internetCalls, 0, "global fetch is never used");
  const source = readFileSync(new URL("../api/relay.mjs", import.meta.url), "utf8");
  assert.doesNotMatch(source, /[^.]\bfetch\(/, "only binding.fetch appears in the relay client");
  assert.doesNotMatch(source, /wempos-forum\.com/, "no public forum origin in the relay client");
});

test("a missing RELAY_KEY is a null answer with NO subrequest (fail closed)", async () => {
  const binding = jsonBinding({ valid: true });
  for (const key of [undefined, "", 42]) {
    assert.equal(await relayVerify({ RELAY_KEY: key, FORUM_RELAY: binding }, "wempos", "x"), null);
  }
  assert.equal(binding.calls.length, 0);
});

test("a non-2xx answer, a thrown fetch, or non-JSON is a null", async () => {
  assert.equal(await relayVerify(envWith(mockBinding(() => { throw new Error("down"); })), "w", "x"), null);
  assert.equal(await relayVerify(envWith(jsonBinding({ error: "refused" }, 403)), "w", "x"), null);
  assert.equal(await relayVerify(envWith(mockBinding(() => new Response("<html>", { status: 200 }))), "w", "x"), null);
});

test("the relay client cannot set a password: no set verb exists", () => {
  assert.equal(relay.relaySet, undefined);
  const source = readFileSync(new URL("../api/relay.mjs", import.meta.url), "utf8");
  assert.doesNotMatch(source, /password-set|prepare\(|PASSWORD_PEPPER|password_hash/);
  for (const file of ["../api/accounts.mjs", "../api/manage.mjs", "../api/sso.mjs", "../api/ticket-redeem.mjs", "../worker.mjs"]) {
    assert.doesNotMatch(readFileSync(new URL(file, import.meta.url), "utf8"), /password-set|relaySet/, file);
  }
});

test("wrangler.toml binds FORUM_RELAY to the SignInRelay entrypoint with caller props", () => {
  const toml = readFileSync(new URL("../wrangler.toml", import.meta.url), "utf8");
  assert.match(toml, /\[\[services\]\]\nbinding = "FORUM_RELAY"\nservice = "wempos-forum"\nentrypoint = "SignInRelay"\n\n  \[services\.props\]\n  caller = "accounts"/);
  assert.doesNotMatch(toml, /FORUM_WORKER/);
});
