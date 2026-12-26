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

// Migration 0003 scoping pin: one ALTER on Accounts' own wa_sso_sessions
// table adding the auth_epoch column sessions are bound to.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

const sql = readFileSync(new URL("../migrations/0003_wa_session_epoch.sql", import.meta.url), "utf8");
const statements = sql.replace(/--[^\n]*/g, "").split(";").map((part) => part.trim()).filter(Boolean);

test("migration 0003 is exactly one ALTER adding auth_epoch to wa_sso_sessions", () => {
  assert.equal(statements.length, 1);
  assert.match(statements[0], /^ALTER TABLE wa_sso_sessions ADD COLUMN auth_epoch INTEGER NOT NULL DEFAULT 0$/);
});

test("0003 has no DROP, PRAGMA, DELETE, INSERT or UPDATE", () => {
  const stripped = sql.replace(/--[^\n]*/g, "");
  for (const word of [/\bDROP\b/i, /\bPRAGMA\b/i, /\bDELETE\b/i, /\bINSERT\b/i, /\bUPDATE\b/i]) {
    assert.doesNotMatch(stripped, word);
  }
});
