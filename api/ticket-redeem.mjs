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

// TicketRedeem: the named entrypoint the member sites call over their
// service bindings to trade a one-time sign-in ticket for an identity, and
// to re-check a signed-in user later. Never routed from the public
// internet; the public /api/sso/redeem answers 404 (worker.mjs).
//
//   POST /redeem { code }   → { userId, username, role, authEpoch }
//   POST /status { userId } → { userId, username, role, banned, authEpoch }
//                             or 404 { gone: true }
//
// Caller identity is ctx.props.caller plus that caller's own key
// (api/core/service-keys.mjs, policy in constants.mjs). The ticket's site
// is FIXED by the caller (SSO_TICKET_SITE_BY_CALLER): a ticket redeems
// once, unexpired, and only for the caller whose site it was minted for.
// The ticket code is only ever compared as its sha256 hash.
import { SSO_TICKET_SITE_BY_CALLER, TICKET_REDEEM_POLICY } from "../constants.mjs";
import { hasActiveBan, siteAllowsRole } from "./core/auth.mjs";
import { nowSeconds, sha256Hex } from "./core/crypto.mjs";
import { HttpError, json, rateLimit, readJson } from "./core/http.mjs";
import { authorizeServiceCall } from "./core/service-keys.mjs";
import { publicRole } from "./core/roles.mjs";

// The shared 410: no row, expired, already redeemed, another site's ticket,
// or a user who may no longer sign in there. No oracle for which.
const TICKET_GONE = "This sign-in ticket is no longer valid. Please sign in again.";

async function redeem(request, env, caller) {
  const body = await readJson(request);
  const code = typeof body.code === "string" ? body.code.trim().toLowerCase() : "";
  if (!/^[0-9a-f]{64}$/.test(code)) throw new HttpError(400, "That sign-in ticket is not valid.");

  const site = SSO_TICKET_SITE_BY_CALLER[caller];
  const codeHash = await sha256Hex(code);
  const now = nowSeconds();
  // One guarded statement: the row changes exactly once or not at all.
  const spent = await env.FORUM_DB.prepare(
    "UPDATE wa_login_tickets SET redeemed_at = ?, redeemed_by = ? " +
      "WHERE code_hash = ? AND redeemed_at IS NULL AND expires_at > ? AND return_site = ?",
  ).bind(now, caller, codeHash, now, site).run();
  if (Number(spent && spent.meta && spent.meta.changes) !== 1) throw new HttpError(410, TICKET_GONE);

  const row = await env.FORUM_DB.prepare(
    "SELECT u.id, u.username, u.role, u.auth_epoch FROM wa_login_tickets t " +
      "JOIN users u ON u.id = t.user_id WHERE t.code_hash = ? LIMIT 1",
  ).bind(codeHash).first();
  if (!row) throw new HttpError(410, TICKET_GONE);
  // Re-checked at redeem too: a ban or demotion inside the ticket's life wins.
  if (!siteAllowsRole(site, row.role) || (await hasActiveBan(env, row.id))) {
    throw new HttpError(410, TICKET_GONE);
  }
  return json({
    userId: Number(row.id),
    username: row.username,
    role: publicRole(row.role),
    authEpoch: Number(row.auth_epoch) || 0,
  });
}

async function status(request, env) {
  const body = await readJson(request);
  const userId = Number(body.userId);
  if (!Number.isSafeInteger(userId) || userId < 1) throw new HttpError(400, "That user id is not valid.");
  const row = await env.FORUM_DB.prepare(
    "SELECT id, username, role, auth_epoch FROM users WHERE id = ? LIMIT 1",
  ).bind(userId).first();
  if (!row) return json({ gone: true }, 404);
  return json({
    userId: Number(row.id),
    username: row.username,
    role: publicRole(row.role),
    banned: await hasActiveBan(env, row.id),
    authEpoch: Number(row.auth_epoch) || 0,
  });
}

function errorResponse(error) {
  if (error instanceof HttpError) return json({ error: error.message }, error.status, error.headers);
  console.error("TicketRedeem failed:", error && error.name ? error.name : "UnknownError");
  return json({ error: "Something went wrong." }, 500);
}

export const TicketRedeem = {
  async fetch(request, env, ctx) {
    try {
      if (request.method.toUpperCase() !== "POST") throw new HttpError(405, "Use POST.");
      const path = new URL(request.url).pathname;
      const caller = authorizeServiceCall(request, env, ctx, path, TICKET_REDEEM_POLICY);
      if (!env.FORUM_DB) throw new HttpError(503, "The accounts database is not configured.");
      // Separate buckets per caller and per verb, so status polling can
      // never starve sign-ins.
      await rateLimit(request, env, "redeem", "caller:" + caller + ":" + path);
      if (path === "/redeem") return await redeem(request, env, caller);
      return await status(request, env);
    } catch (error) {
      return errorResponse(error);
    }
  },
};
