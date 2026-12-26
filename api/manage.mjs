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

// Account management routes (owner-approved design section "new account
// management"): the signed-in page's lanes, behind requireCsrf (same-origin +
// live session + X-CSRF-Token) exactly like logout:
//
//   POST /api/password/change
//     Gone (410): passwords are set in one place only, the forum's own
//     settings page. The answer points there.
//
//   GET  /api/sessions
//     The caller's OWN wa_sso_sessions rows, live ones only (expires_at in
//     the WHERE), the current one flagged. Row identity is the non-secret
//     session_id (migration 0002); the SHA-256 token hashes and the CSRF
//     tokens never leave the worker.
//
//   POST /api/sessions/revoke  { sessionId }
//     Deletes that one row for the caller's user. Revoking the CALLING row
//     behaves exactly like logout: the answer expires the wempo_account_session
//     cookie (and tells the page with signedOut: true).
//
//   POST /api/sessions/revoke-all
//     The TRUE sign-out-everywhere: the forum leg runs FIRST through the
//     SignInRelay /sessions-end call (the forum ends every forum session and
//     bumps users.auth_epoch, which also kills every Accounts session for
//     this user, see api/core/auth.mjs), then the accounts' OWN rows go (the
//     calling one INCLUDED: signedOut: true + the expired cookie), then every
//     still-pending wa_login_ticket. A null/degraded relay answer is a
//     fail-closed 503 with nothing deleted: no partial success, ever.
//
// Rate limits: the global write/read tiers run in worker.mjs's dispatch.
import { expiredCookie, readSession, requireCsrf } from "./core/auth.mjs";
import { nowSeconds } from "./core/crypto.mjs";
import { HttpError, json, readJson } from "./core/http.mjs";
import { relayEndSessions } from "./relay.mjs";
import { FORUM_SETTINGS_URL } from "../constants.mjs";

// The sign-out-everywhere leg's own fail-closed copy (same shared tone, the
// right fact: NOTHING was deleted if the relay leg could not establish it —
// no partial success, ever).
const RELAY_SESSION_UNAVAILABLE =
  "Signing out everywhere is temporarily unavailable, so nothing was " +
  "changed. Try again in a moment.";

// The session_id shape mint.ts mints (16 bytes, lowercase hex). A malformed
// id is a shape 400 before any storage question is asked — sso.mjs's
// 64-hex lesson, one size down.
const SESSION_ID_PATTERN = /^[0-9a-f]{32}$/;

function handlePasswordChangeRoute() {
  return json({
    error: "passwords are changed on the forum now! head to your forum settings: " + FORUM_SETTINGS_URL,
    settingsUrl: FORUM_SETTINGS_URL,
  }, 410);
}

async function handleSessionsListRoute(request, env) {
  const session = await readSession(request, env);
  if (!session || !session.user) throw new HttpError(401, "Please sign in to do that.");
  // The caller's own rows, live ones only; the expiry predicate rides the
  // WHERE exactly like the session-boot read. Only the non-secret
  // session_id + the two timestamps ever leave the worker.
  const list = await env.FORUM_DB.prepare(
    "SELECT session_id, created_at, expires_at FROM wa_sso_sessions " +
      "WHERE user_id = ? AND expires_at > ? ORDER BY created_at DESC, session_id DESC",
  ).bind(Number(session.user.id), nowSeconds()).all();
  const rows = list && Array.isArray(list.results) ? list.results : [];
  return json({
    sessions: rows
      // A row without a minted id (only possible across a missed migration)
      // is not revocable one-by-one — it stays for revoke-all, never the page.
      .filter((row) => typeof row.session_id === "string" && SESSION_ID_PATTERN.test(row.session_id))
      .map((row) => ({
        id: row.session_id,
        createdAt: Number(row.created_at),
        expiresAt: Number(row.expires_at),
        current: row.session_id === session.sessionId,
      })),
  });
}

async function handleSessionRevokeRoute(request, env) {
  const session = await requireCsrf(request, env);
  if (!session.user) throw new HttpError(401, "Please sign in to do that.");
  const body = await readJson(request);
  const sessionId = typeof body.sessionId === "string" ? body.sessionId.toLowerCase() : "";
  if (!SESSION_ID_PATTERN.test(sessionId)) {
    throw new HttpError(400, "That session is not valid.");
  }
  // The row must be the CALLING user's own and still live — a foreign or
  // expired id is the same "already gone" answer (no oracle for which).
  const row = await env.FORUM_DB.prepare(
    "SELECT token_hash FROM wa_sso_sessions " +
      "WHERE session_id = ? AND user_id = ? AND expires_at > ? LIMIT 1",
  ).bind(sessionId, Number(session.user.id), nowSeconds()).first();
  if (!row) throw new HttpError(404, "That session is already gone.");
  await env.FORUM_DB.prepare(
    "DELETE FROM wa_sso_sessions WHERE session_id = ? AND user_id = ?",
  ).bind(sessionId, Number(session.user.id)).run();

  // Revoking the CALLING session behaves exactly like logout: the answer
  // expires the cookie (and the page drops to the sign-in form).
  const signedOut = row.token_hash === session.tokenHash;
  if (!signedOut) {
    return json({ revoked: true, signedOut: false });
  }
  // json() already rides the security-header set + no-store; the cookie is
  // the expired one (the logout answer's Set-Cookie, manage-shaped).
  return json({ revoked: true, signedOut: true }, 200, {
    "Set-Cookie": expiredCookie(request),
  });
}

async function handleSessionRevokeAllRoute(request, env) {
  const session = await requireCsrf(request, env);
  if (!session.user) throw new HttpError(401, "Please sign in to do that.");
  const userId = Number(session.user.id);

  // Leg 0 — the forum. /sessions-end ends every forum session and bumps
  // users.auth_epoch, so the blog and chat drop theirs at their next status
  // check. Accounts never touches `sessions` directly. THE RELAY LEG RUNS
  // FIRST and a null/degraded answer is a fail-closed 503 with NOTHING
  // deleted: no partial success, ever.
  const sites = await relayEndSessions(env, userId);
  if (!sites || typeof sites.revoked !== "number") {
    throw new HttpError(503, RELAY_SESSION_UNAVAILABLE);
  }

  // Leg 1 — the accounts SITE's own rows, the CALLING ONE INCLUDED (the
  // token_hash <> ? exclusion is gone: "everywhere" is literally true, so
  // the caller's answer below carries signedOut: true + the expired cookie,
  // exactly like the calling-row revoke above).
  const result = await env.FORUM_DB.prepare(
    "DELETE FROM wa_sso_sessions WHERE user_id = ?",
  ).bind(userId).run();

  // Leg 2 — the handshake's re-entry hole: a minted-but-unredeemed ticket
  // (up to SSO_TICKET_TTL_SECONDS of life) would let a stale tab hop right
  // back to a member site AFTER the everywhere press. Those go too —
  // redeemed ones are already spent, so only the pending lane is deleted.
  const tickets = await env.FORUM_DB.prepare(
    "DELETE FROM wa_login_tickets WHERE user_id = ? AND redeemed_at IS NULL",
  ).bind(userId).run();

  const revoked = Number(result && result.meta && result.meta.changes) || 0;
  const pendingTickets = Number(tickets && tickets.meta && tickets.meta.changes) || 0;
  // json() rides the security-header set + no-store; the cookie is the
  // expired one (the calling-row answer's Set-Cookie, manage-shaped).
  return json({ revoked, sites: sites.revoked, tickets: pendingTickets, signedOut: true }, 200, {
    "Set-Cookie": expiredCookie(request),
  });
}

export async function handleManageRoutes(request, env, path, method) {
  if (path === "/api/password/change" && method === "POST") {
    return handlePasswordChangeRoute();
  }
  if (path === "/api/sessions" && method === "GET") {
    return handleSessionsListRoute(request, env);
  }
  if (path === "/api/sessions/revoke" && method === "POST") {
    return handleSessionRevokeRoute(request, env);
  }
  if (path === "/api/sessions/revoke-all" && method === "POST") {
    return handleSessionRevokeAllRoute(request, env);
  }
  return undefined;
}
