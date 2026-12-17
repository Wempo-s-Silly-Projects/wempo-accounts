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

import { test } from "node:test";
import assert from "node:assert/strict";
import { createClient } from "@libsql/client";
import { TursoD1, withTurso } from "../api/turso-db.mjs";

test("the Turso adapter answers like D1 for prepare/bind/first/all/run", async () => {
  const client = createClient({ url: "file::memory:", intMode: "number" });
  await client.execute("CREATE TABLE t (id INTEGER PRIMARY KEY, name TEXT, flag INTEGER, data BLOB)");
  const db = new TursoD1(client);
  const insert = await db.prepare("INSERT INTO t (name, flag, data) VALUES (?, ?, ?)").bind("a", true, new Uint8Array([1, 2])).run();
  assert.equal(insert.success, true);
  assert.deepEqual(insert.meta, { changes: 1, last_row_id: 1 });
  assert.deepEqual(await db.prepare("SELECT name, flag FROM t WHERE id = ?").bind(1).first(), { name: "a", flag: 1 });
  assert.equal(await db.prepare("SELECT name FROM t WHERE id = ?").bind(1).first("name"), "a");
  assert.equal(await db.prepare("SELECT name FROM t WHERE id = ?").bind(9).first(), null);
  const { results } = await db.prepare("SELECT data FROM t").all();
  assert.deepEqual([...results[0].data], [1, 2]);
  assert.throws(() => db.prepare("SELECT ?").bind(undefined), /D1_TYPE_ERROR/);
});

test("withTurso swaps FORUM_DB only when TURSO_DATABASE_URL is set, one client per URL", () => {
  const d1 = { prepare() {} };
  assert.equal(withTurso({ FORUM_DB: d1 }).FORUM_DB, d1);
  assert.equal(withTurso({ FORUM_DB: d1, TURSO_DATABASE_URL: "" }).FORUM_DB, d1);
  const env = { FORUM_DB: d1, TURSO_DATABASE_URL: "https://example.invalid", TURSO_AUTH_TOKEN: "t", OTHER: 1 };
  const first = withTurso(env);
  assert.ok(first.FORUM_DB instanceof TursoD1);
  assert.equal(first.OTHER, 1);
  assert.equal(withTurso(env).FORUM_DB, first.FORUM_DB);
  assert.equal(env.FORUM_DB, d1, "the shared env is not changed");
});

test("rows are plain own properties: a __proto__ column can't swap the prototype, missing columns are null", async () => {
  const db = new TursoD1(createClient({ url: "file::memory:", intMode: "number" }));
  const row = await db.prepare('SELECT 1 AS "__proto__", 2 AS b').first();
  assert.equal(Object.getPrototypeOf(row), Object.prototype);
  assert.equal(Object.hasOwn(row, "__proto__"), true);
  assert.equal(row.b, 2);
  assert.equal(await db.prepare("SELECT 2 AS b").first("constructor"), null);
  assert.equal(await db.prepare("SELECT 2 AS b").first("b"), 2);
});
