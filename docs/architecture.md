# Wempo Accounts architecture

Wempo Accounts (<https://accounts.wempos-forum.com>) is the staff sign-in
home for Wempo's sites. Members sign in on the forum itself (since Dec 15);
the forum, Wempo Chat and Wempo's Blog trust Accounts through a one-time
ticket handoff. Accounts are made, and passwords set, only on the forum.

## Pieces

| Piece | Where | Role |
| --- | --- | --- |
| Worker entry | `worker.mjs` | Routes `/api/*` to `api/accounts.mjs`; everything else is served from `public/` with the same security headers. |
| Sign-in, session | `api/accounts.mjs`, `api/core/auth.mjs` | `POST /api/login`, `GET /api/me`, `POST /api/logout`. `POST /api/register` answers `410` with the forum's sign-up link. |
| Single sign-on | `api/sso.mjs`, `api/ticket-redeem.mjs` | `POST /api/sso/ticket` (browser). Redeem and status go through the `TicketRedeem` named entrypoint only; public `/api/sso/redeem` answers `404`. |
| Service-binding checks | `api/core/service-keys.mjs` | Caller from `ctx.props.caller`, one key per caller, fixed scope per caller. |
| Account management | `api/manage.mjs` | `GET /api/sessions`, `POST /api/sessions/revoke`, `POST /api/sessions/revoke-all`. `POST /api/password/change` answers `410` pointing to the forum's settings. |
| Credential relay client | `api/relay.mjs` | Calls the forum's `SignInRelay` entrypoint for password verify, 2FA verify, and ending sessions. |
| Page | `public/index.html`, `public/js/accounts.js` | One page with two states: sign in, manage account. Sign-up and password change link to the forum. |

## Data

Accounts shares the forum's D1 database.

- **Reads:** the forum's `users` table (identity, role, two-factor state,
  `auth_epoch`) and the `bans` table (active bans).
- **Owns:** `wa_sso_sessions` (Accounts sessions: token hash, CSRF token,
  public `session_id`, expiry) and `wa_login_tickets` (ticket hash, user,
  `return_site`, expiry, redeemed time and redeeming worker). See
  `migrations/0001_wa_sessions.sql`, `0002_wa_session_ids.sql` and
  `0003_wa_session_epoch.sql` (each session's `auth_epoch`).
- **Never touches:** password hashes or the password pepper. Those live only
  in the forum worker.

Accounts never writes the forum's tables.

## Credentials stay in the forum

Every credential question goes to the forum's `SignInRelay` named
entrypoint, only through the `FORUM_RELAY` service binding (props
`{ caller: "accounts" }`), with the `X-Relay-Key` header set to this
worker's own `RELAY_KEY`:

- `/password-verify` — is this username and password correct? The answer
  carries no hash or salt.
- `/totp-verify` — is this 2FA code right (for a sealed seed)?
- `/sessions-end` — end all of this user's forum sessions and bump
  `users.auth_epoch`.

Accounts never asks the forum to set a password. If the binding or key is
missing or the forum doesn't answer, the call returns nothing and the action
fails closed. There is no plain-internet fallback.

## Sign-in

1. Same-origin check, then the sign-in rate limits (by IP and by account).
2. Password check through the relay.
3. An active forum ban refuses the sign-in.
4. If the account has two-factor turned on, the page re-submits with the
   6-digit code, which Accounts checks against the stored TOTP secret
   (with its own rate limit).
5. A new `wa_sso_sessions` row and the `wempo_account_session` cookie
   (HttpOnly, SameSite=Lax, 30 days). The row stores the user's current
   `users.auth_epoch`; a session whose epoch no longer matches is deleted on
   its next use. The forum bumps the epoch on every password set,
   sign-out-everywhere, role change and ban.

Two-factor setup and backup codes are not part of Accounts today.

## Single sign-on

1. The production Forum, beta Forum, Wempo Chat or Wempo's Blog links to
   Accounts with its exact return origin.
2. After sign-in, the page posts that `return` to `/api/sso/ticket`. The
   value must exactly equal an entry in `SSO_RETURN_ALLOWLIST`
   (`constants.mjs`). The live `users` row is re-read: an active ban, or a
   role the site does not take (`SSO_SITE_ROLES`: chat and the blog are
   staff-only), refuses the ticket.
3. Accounts mints a random 32-byte ticket, stores only its SHA-256 hash with
   a 60-second expiry, and redirects to `<return>/?wt=<ticket>`.
4. The site's worker calls `TicketRedeem` `/redeem` over its service
   binding with its own `X-Redeem-Key`. The caller comes from
   `ctx.props.caller` (`forum`, `forum-beta`, `chat`, `blog`), and the
   ticket's site is fixed by the caller (`SSO_TICKET_SITE_BY_CALLER`). One
   guarded `UPDATE` marks the ticket redeemed only if it is unused,
   unexpired, and was minted for that caller's site. Ban and role are
   checked again. Every failure is the same `410`.
5. The redeem answers `{ userId, username, role, authEpoch }` and the site
   starts its own session. Sites re-check `TicketRedeem` `/status`
   (`{ userId, username, role, banned, authEpoch }`, or `404 { gone: true }`)
   at most every 5 minutes and end the session on any change.

### Service-binding keys

Each caller has its own key. Accounts holds `REDEEM_KEYS_FORUM`,
`REDEEM_KEYS_FORUM_BETA`, `REDEEM_KEYS_CHAT` and `REDEEM_KEYS_BLOG`, each a
space-separated list of accepted keys at least 32 characters long. A key
works only with its own caller's props. Rotation: add the new key here,
switch the caller to it, then drop the old key. Unknown caller, wrong key or
an out-of-scope path answers `403`; a missing key list answers `503`; an
unknown path answers `404`. Keys are compared in constant time and are never
logged.

Signing out of the forum sends the browser to `/?signout=1`, which ends the
Accounts session (only when `document.referrer` is an exact member origin,
see `public/js/signout.js`; otherwise the page ignores it) and shows the sign-in form without redirecting back.

## Sessions and sign-out everywhere

- `GET /api/sessions` lists the caller's live Accounts sessions by
  `session_id`; token hashes never leave the worker.
- `POST /api/sessions/revoke` ends one session (ending the current one
  signs you out).
- `POST /api/sessions/revoke-all` first calls the relay's `/sessions-end`
  (the forum ends its sessions and bumps `users.auth_epoch`, so the blog and
  chat drop theirs at their next status check), then deletes all of the
  user's Accounts sessions and unused tickets. If the relay fails, nothing
  is deleted.

All management routes require the session cookie, a same-origin request,
and the `X-CSRF-Token` header.

## Rate limits

Each tier is a Workers rate limiter declared in `wrangler.toml` and mapped
in `constants.mjs`:

| Tier | Limit | Used by |
| --- | --- | --- |
| login | 10 / min | sign-in, ticket minting |
| totp | 10 / min | two-factor codes |
| redeem | 30 / min | `TicketRedeem`, keyed by caller and path |
| read | 180 / min | every GET |
| write | 45 / min | every other request |
