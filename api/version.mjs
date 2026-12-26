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

// What a release check needs to see from outside (the forum has the first two
// under the same names, api/session.ts):
//   GET /api/version        → the version name and the commit of this build.
//                             COMMIT_SHA is set by the deploy (release.mjs);
//                             "" means somebody deployed without it.
//   GET /api/version/schema → the names of the migrations applied to the
//                             shared database. They are public: they are the
//                             file names in migrations/ of both repositories.
//   GET /api/version/relay  → does the forum accept our relay token on every
//                             call, and answer a made-up sign-in? Sign-in
//                             answers the same 401 for a wrong password and a
//                             broken relay on purpose, so this is the only
//                             way to see from outside that nobody can sign in.
// None of them writes anything; all ride the read limiter in worker.mjs.
import { json } from "./core/http.mjs";
import { relayStatus } from "./relay.mjs";

const text = (value) => (typeof value === "string" ? value : "");

async function schemaAnswer(env) {
  const { results } = await env.FORUM_DB.prepare("SELECT name FROM d1_migrations ORDER BY name").all();
  return json({ migrations: results.map((row) => String(row.name)) });
}

async function relayAnswer(env) {
  const status = await relayStatus(env);
  if (status === "ok") return json({ relay: "ok" });
  return json({ error: "Sign-in can't reach the forum.", code: status }, 503);
}

export async function handleVersionRoutes(env, path, method) {
  if (method !== "GET") return undefined;
  if (path === "/api/version") return json({ version: text(env.VERSION), commit: text(env.COMMIT_SHA) });
  if (path === "/api/version/schema") return schemaAnswer(env);
  if (path === "/api/version/relay") return relayAnswer(env);
  return undefined;
}
