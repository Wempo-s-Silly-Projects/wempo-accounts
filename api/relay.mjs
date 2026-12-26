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

// Credential relay client. Accounts never holds the password pepper or a
// hash: the forum does. So every credential question goes to the forum's
// SignInRelay named entrypoint, ONLY through the FORUM_RELAY service binding
// (wrangler.toml: entrypoint "SignInRelay", props { caller: "accounts" }).
// There is no plain-internet path. The forum checks the caller's props AND
// this worker's own key (X-Relay-Key = env.RELAY_KEY, one key per caller).
//   relayVerify     → /password-verify: are these credentials correct?
//   relayTotpVerify → /totp-verify: is this 2FA code right? (sealed seeds
//                     are opened forum-side only)
//   relayEndSessions → /sessions-end: end every forum session for this user
//                     and bump users.auth_epoch (which also ends this user's
//                     Accounts sessions, see api/core/auth.mjs)
// Accounts never asks the forum to set a password. Every call degrades to
// null (no binding, no key, unreachable, non-2xx, bad JSON) and callers fail
// their credential path closed. The key is never logged or echoed.
const RELAY_ORIGIN = "https://relay.internal";
const RELAY_TIMEOUT_MS = 10_000;

async function relayCall(env, path, body) {
  const binding = env.FORUM_RELAY;
  if (!binding || typeof binding.fetch !== "function") return null;
  if (!env.RELAY_KEY || typeof env.RELAY_KEY !== "string") return null;

  let response;
  try {
    response = await binding.fetch(new Request(RELAY_ORIGIN + path, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Relay-Key": env.RELAY_KEY },
      body: JSON.stringify(body),
      signal: AbortSignal.timeout(RELAY_TIMEOUT_MS),
    }));
  } catch {
    return null; // forum unreachable: the credential path fails closed
  }
  if (!response.ok) return null;
  try {
    return await response.json();
  } catch {
    return null;
  }
}

export async function relayVerify(env, username, password) {
  return relayCall(env, "/password-verify", { username, password });
}

export async function relayTotpVerify(env, userId, code) {
  return relayCall(env, "/totp-verify", { userId: Number(userId), code });
}

export async function relayEndSessions(env, userId) {
  return relayCall(env, "/sessions-end", { userId: Number(userId) });
}
