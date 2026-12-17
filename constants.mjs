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
  register: "WA_REGISTER_RATE_LIMITER",
  totp: "WA_TOTP_RATE_LIMITER",
  // The account-management password-change lane (api/manage.mjs): a
  // credential-weight class on its own strict tier, like login — the
  // IP pass then the account pass answer BEFORE any relay call.
  password: "WA_PASSWORD_RATE_LIMITER",
  read: "WA_READ_RATE_LIMITER",
  // The SSO redeem lane (api/sso.mjs): on the service-binding leg no browser
  // IP exists, so the caller keys the bucket on the validated relay/worker
  // identity (the sso.mjs call site) — one throttle tier for every hit of
  // the D1 write+read the redeem is.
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

// The redeem caller's declared identity: the X-Relay-Worker slug maps to the
// member origin that slug's worker may redeem tickets FOR (api/sso.mjs makes
// the ticket's own return_site the enforced predicate — a ticket redeems
// only for the site it was minted for). NOT an auth boundary: the relay token validated
// constant-time is the whole auth, and a slug is trusted only AFTER that.
// The keys/values must exactly cover SSO_RETURN_ALLOWLIST — a slug that maps
// to no allowlisted origin redeems nothing (unknown/absent → the shared 410).
export const SSO_TICKET_SITE_BY_WORKER = Object.freeze({
  "wempos-forum": "https://wempos-forum.com",
  "wempos-forum-beta": "https://beta.wempos-forum.com",
  "wempos-chat-beta": "https://chat.wempos-forum.com",
  "wempos-blog": "https://blog.wempos-forum.com",
});
