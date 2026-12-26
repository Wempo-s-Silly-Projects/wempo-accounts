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

// Wempo Accounts constants: the rate-limit scope → binding map (the WA_*
// limiters in wrangler.toml, ids in a fresh range) and the phase-2
// handshake constants.
export const RATE_LIMIT_BINDINGS = Object.freeze({
  login: "WA_LOGIN_RATE_LIMITER",
  totp: "WA_TOTP_RATE_LIMITER",
  read: "WA_READ_RATE_LIMITER",
  // The TicketRedeem entrypoint (api/ticket-redeem.mjs): a service-binding
  // call carries no browser IP, so the bucket keys on the calling worker's
  // ctx.props.caller (checked against its key first).
  redeem: "WA_REDEEM_RATE_LIMITER",
  write: "WA_WRITE_RATE_LIMITER",
});

// The accounts-site session table and cookie: sessions live ONLY in
// wa_sso_sessions (migration 0001) and the cookie stays on the accounts
// host — each member site keeps its own local session (the sign-off's
// per-site cookie decision).
export const SESSION_COOKIE = "wempo_account_session";
export const SESSION_TTL_SECONDS = 60 * 60 * 24 * 30;

// The phase-2 handshake (the sign-off's §2). SSO_RETURN_ALLOWLIST is the
// EXACT-MATCH allowlist of member-site origins a `?return=` may name — an
// equality probe against this array, never a contains/regex (the
// unanchored-regex advisory's lesson: an exact-match predicate beats a
// pattern). SSO_TICKET_TTL_SECONDS caps the one-time ticket's life: a
// `wa_login_tickets` row's expires_at is at most this many seconds past mint.
export const SSO_RETURN_ALLOWLIST = Object.freeze([
  "https://wempos-forum.com",
  "https://beta.wempos-forum.com",
  // Wempo Chat beta: employees sign in there with Wempo Accounts.
  "https://chat.wempos-forum.com",
  // Wempo's Blog: employees sign in to write posts.
  "https://blog.wempos-forum.com",
]);
export const SSO_TICKET_TTL_SECONDS = 60;

// The TicketRedeem callers (ctx.props.caller, set in each caller's own
// wrangler config). Each caller's ticket site is FIXED here: a ticket
// redeems only for the site it was minted for, and the site comes from the
// caller's props, never from a request header. The values must exactly
// cover SSO_RETURN_ALLOWLIST.
export const SSO_TICKET_SITE_BY_CALLER = Object.freeze({
  forum: "https://wempos-forum.com",
  "forum-beta": "https://beta.wempos-forum.com",
  chat: "https://chat.wempos-forum.com",
  blog: "https://blog.wempos-forum.com",
});

// Which stored users.role values a site's ticket may carry (null = any
// role). Chat and the blog are staff-only; the forum takes every member.
// Checked at ticket mint AND at redeem, against the live users row.
export const SSO_SITE_ROLES = Object.freeze({
  "https://wempos-forum.com": null,
  "https://beta.wempos-forum.com": null,
  "https://chat.wempos-forum.com": Object.freeze(["moderator", "admin"]),
  "https://blog.wempos-forum.com": Object.freeze(["moderator", "admin"]),
});

// The TicketRedeem policy (api/core/service-keys.mjs): the key header, the
// known paths, and per caller the env var holding its accepted keys
// (space-separated, so a key rotation never fails a sign-in) and its scope.
export const TICKET_REDEEM_POLICY = Object.freeze({
  header: "X-Redeem-Key",
  paths: Object.freeze(["/redeem", "/status"]),
  callers: Object.freeze({
    forum: Object.freeze({ keysEnv: "REDEEM_KEYS_FORUM", scopes: Object.freeze(["/redeem", "/status"]) }),
    "forum-beta": Object.freeze({ keysEnv: "REDEEM_KEYS_FORUM_BETA", scopes: Object.freeze(["/redeem", "/status"]) }),
    chat: Object.freeze({ keysEnv: "REDEEM_KEYS_CHAT", scopes: Object.freeze(["/redeem", "/status"]) }),
    blog: Object.freeze({ keysEnv: "REDEEM_KEYS_BLOG", scopes: Object.freeze(["/redeem", "/status"]) }),
  }),
});

// Sign-up and password changes live on the forum now (one place sets a
// password, one sign-up path with all the forum's own checks).
export const FORUM_SIGNUP_URL = "https://wempos-forum.com/signin";
export const FORUM_SETTINGS_URL = "https://wempos-forum.com/?settings";
