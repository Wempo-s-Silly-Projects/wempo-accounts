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

// The ?signout=1 land only ends the Accounts session for a browser a member
// site handed over (code scanning alert #1, js/user-controlled-bypass): the
// query string alone must never be enough, or any page could sign a staffer
// out with a link.
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { isTrustedSignout, SIGNOUT_REFERRER_ORIGINS } from "../public/js/signout.js";
import { SSO_RETURN_ALLOWLIST } from "../constants.mjs";

test("signout from each member site is honoured", () => {
  for (const origin of SIGNOUT_REFERRER_ORIGINS) {
    assert.equal(isTrustedSignout("?signout=1", origin + "/"), true, origin);
  }
  assert.equal(isTrustedSignout("?signout=1", "https://wempos-forum.com/t/some-post?x=1"), true);
});

test("signout with no referrer, a foreign referrer or a look-alike is ignored", () => {
  for (const referrer of [
    "",
    undefined,
    "not a url",
    "https://evil.example/",
    "https://wempos-forum.com.evil.example/",
    "https://evilwempos-forum.com/",
    "http://wempos-forum.com/",
    "https://wempos-forum.com:8443/",
    "https://accounts.wempos-forum.com/",
  ]) {
    assert.equal(isTrustedSignout("?signout=1", referrer), false, String(referrer));
  }
});

test("no signout parameter means no signout, whatever the referrer", () => {
  assert.equal(isTrustedSignout("", "https://wempos-forum.com/"), false);
  assert.equal(isTrustedSignout("?return=https://wempos-forum.com", "https://wempos-forum.com/"), false);
});

test("the browser list matches the server's member-origin allowlist", () => {
  assert.deepEqual([...SIGNOUT_REFERRER_ORIGINS].sort(), [...SSO_RETURN_ALLOWLIST].sort());
});

test("accounts.js gates the signout land through isTrustedSignout", () => {
  const source = readFileSync(new URL("../public/js/accounts.js", import.meta.url), "utf8");
  assert.match(source, /if \(isTrustedSignout\(window\.location\.search, document\.referrer\)\)/);
  assert.doesNotMatch(source, /get\("signout"\)/);
});
