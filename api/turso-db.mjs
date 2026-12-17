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

// Turso (libSQL) behind the same D1 shape Accounts already uses: prepare,
// bind, first, all, run. Accounts shares its database with the forum, so the
// two move together: when TURSO_DATABASE_URL is set, withTurso() swaps
// env.FORUM_DB for this adapter; when it's empty, the D1 binding stays.
// Mirrors the forum's api/core/forum-db-libsql.ts.
import { createClient } from "@libsql/client/web";

function toValue(value) {
  if (value === undefined) throw new TypeError("D1_TYPE_ERROR: Type 'undefined' not supported for value 'undefined'");
  if (typeof value === "boolean") return value ? 1 : 0;
  if (ArrayBuffer.isView(value)) return new Uint8Array(value.buffer, value.byteOffset, value.byteLength);
  if (value instanceof ArrayBuffer) return new Uint8Array(value);
  return value;
}

// Object.fromEntries makes own properties, so a column named __proto__ is
// just a column and never replaces the row's prototype.
function rowsToObjects(result) {
  return result.rows.map((row) => {
    const values = Array.from(row, (value) => (value instanceof ArrayBuffer ? new Uint8Array(value) : value));
    return Object.fromEntries(result.columns.map((column, index) => [column, values.at(index)]));
  });
}

class TursoStatement {
  constructor(client, sql, args) {
    this.client = client;
    this.sql = sql;
    this.args = args;
  }

  bind(...values) {
    return new TursoStatement(this.client, this.sql, values.map(toValue));
  }

  async #execute() {
    const result = await this.client.execute({ sql: this.sql, args: this.args });
    return {
      results: rowsToObjects(result),
      success: true,
      meta: {
        changes: result.rowsAffected,
        last_row_id: result.lastInsertRowid === undefined ? 0 : Number(result.lastInsertRowid),
      },
    };
  }

  async first(column) {
    const { results } = await this.#execute();
    const row = results[0];
    if (!row) return null;
    if (column === undefined) return row;
    // only the row's own columns: first("constructor") is null, like D1, not Object.
    return Object.hasOwn(row, column) ? (Object.entries(row).find(([name]) => name === column)?.[1] ?? null) : null;
  }

  all() {
    return this.#execute();
  }

  run() {
    return this.#execute();
  }
}

export class TursoD1 {
  constructor(client) {
    this.client = client;
  }

  prepare(sql) {
    return new TursoStatement(this.client, sql, []);
  }
}

const adapters = new Map();

// One client per URL + token per isolate; the token is never logged.
export function withTurso(env) {
  const url = env?.TURSO_DATABASE_URL;
  if (!url) return env;
  const token = env.TURSO_AUTH_TOKEN || "";
  const key = url + "\n" + token;
  let adapter = adapters.get(key);
  if (!adapter) {
    adapter = new TursoD1(createClient({ url, intMode: "number", ...(token ? { authToken: token } : {}) }));
    adapters.set(key, adapter);
  }
  return { ...env, FORUM_DB: adapter };
}
