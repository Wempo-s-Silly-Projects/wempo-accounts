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

// The browser side of the sign-in hand-off:
//
//   POST /api/sso/ticket — same-origin + a live wa_sso_sessions session + a
//     'return' that EXACTLY equals one of the allowlisted site origins
//     (constants.mjs, an equality probe, no contains, no regex). The live
//     users row is re-read: an active ban or a role the destination site
//     does not take refuses the ticket. Success mints a ONE-TIME ticket code
//     (≤60 s, stored only as its sha256 hash) and answers { redirect }.
//
// The member sites redeem the ticket through the TicketRedeem named
// entrypoint (api/ticket-redeem.mjs) over their service bindings only.
//
// No CSRF token is carried by the ticket route, deliberately: the browser's
// Origin header IS the gate here, and the route mints no lasting authority.
import { assertSameOrigin, hasActiveBan, readSession, siteAllowsRole } from "./core/auth.mjs";
import { hex, nowSeconds, sha256Hex } from "./core/crypto.mjs";
import { HttpError, json, rateLimit, readJson } from "./core/http.mjs";
import { SSO_RETURN_ALLOWLIST, SSO_TICKET_TTL_SECONDS } from "../constants.mjs";

export const BANNED_MESSAGE = "This account is banned right now, so it can't sign in.";

// The ticket code shown to the browser once: 32 bytes of CSPRNG as lowercase
// hex (the only form it takes anywhere — the table stores its hash alone).
function randomTicketCode() {
  return hex(crypto.getRandomValues(new Uint8Array(32)));
}

async function handleTicketRoute(request, env) {
  // The browser's own flow, so the browser's gates: same origin (the login
  // page POSTs), then the same strict tier the login itself rides.
  assertSameOrigin(request);
  await rateLimit(request, env, "login");

  const body = await readJson(request);
  const session = await readSession(request, env);
  if (!session || !session.user) throw new HttpError(401, "Please sign in to do that.");

  // The exact-match allowlist: the return must BE one of the site origins,
  // letter for letter — no suffix games, no substring rides, no case folds.
  const returnOrigin = typeof body.return === "string" ? body.return : "";
  if (returnOrigin.length > 2048 || SSO_RETURN_ALLOWLIST.indexOf(returnOrigin) < 0) {
    throw new HttpError(403, "This sign-in destination is not allowed.");
  }

  // The live users row decides, not the session snapshot: a ban or a role
  // that no longer fits the destination site refuses the ticket.
  const live = await env.FORUM_DB.prepare("SELECT role FROM users WHERE id = ? LIMIT 1")
    .bind(session.user.id).first();
  if (!live) throw new HttpError(401, "Please sign in to do that.");
  if (await hasActiveBan(env, session.user.id)) {
    throw new HttpError(403, BANNED_MESSAGE);
  }
  if (!siteAllowsRole(returnOrigin, live.role)) {
    throw new HttpError(403, "This account can't sign in to that site.");
  }

  // The one-time ticket: raw code to the browser ONCE (it rides the redirect
  // URL back to the site), the hash is the only stored form, ≤60s lifetime.
  const now = nowSeconds();
  const code = randomTicketCode();
  const codeHash = await sha256Hex(code);
  await env.FORUM_DB.prepare(
    "INSERT INTO wa_login_tickets (code_hash, user_id, return_site, expires_at) VALUES (?, ?, ?, ?)",
  ).bind(codeHash, session.user.id, returnOrigin, now + SSO_TICKET_TTL_SECONDS).run();
  // Housekeeping mirrors createSession's expiry sweep — Accounts' own table.
  await env.FORUM_DB.prepare("DELETE FROM wa_login_tickets WHERE expires_at <= ?").bind(now).run();

  return json({ redirect: returnOrigin + "/?wt=" + code });
}

export async function handleSsoRoutes(request, env, path, method) {
  if (path === "/api/sso/ticket" && method === "POST") {
    return handleTicketRoute(request, env);
  }
  return undefined;
}
