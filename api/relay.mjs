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

// Credential relay client: Accounts' password pepper NEVER exists on this
// worker — the pepper lives ONLY on the forum worker as a wrangler secret,
// and the shared users table stores hashes only the FORUM can verify. So
// every credential question rides the forum worker's token-gated relay
// (wempos-forum's api/relay.mjs), through a service binding (the forum's
// relay contract, Accounts as its consumer):
//   relayVerify     → "are these credentials correct under the forum pepper?"
//   relaySet        → "store this new password under the forum pepper" (the
//                     change-password lane — register pins the contract)
//   relayTotpVerify → "is this 2FA code right?" for a SEALED seed (the forum
//                     stores seeds in an AES box keyed from its pepper, so
//                     only it can open one)
//   relayRevokeAll  → "sign this user out of every member site" (phase 3:
//                     ONE user_id-scoped DELETE on the SHARED `sessions`
//                     table — the forum's wempo_session hashes into
//                     that table — answered with
//                     a count only, no existence oracle)
// relayVerify answers REDACTED (ids, usernames, roles — no salt/hash
// material) and burns the forum's own dummy salt for unknown usernames, so
// a token holder gets no existence oracle. The token is the whole auth
// (RELAY_TOKEN secret on BOTH workers); every call degrades gracefully: an
// unconfigured token or an unreachable forum returns null and callers fail
// their credential path closed.
const RELAY_ORIGIN = "https://wempos-forum.com";
const RELAY_TIMEOUT_MS = 10_000;
// Same-zone subrequests to a SIBLING workers.dev script 404 at the edge
// without entering the forum worker (the sibling-worker lesson), so THIS absolute
// URL rides inside a service binding fetch only.
const RELAY_INTERNAL_ORIGIN = "https://relay.internal";

const hasToken = (env) => Boolean(env.RELAY_TOKEN) && typeof env.RELAY_TOKEN === "string";
const hasBinding = (env) => Boolean(env.FORUM_WORKER) && typeof env.FORUM_WORKER.fetch === "function";

// One request to the forum's relay; throws when the forum can't be reached.
function relayFetch(env, path, body) {
  const headers = { "Content-Type": "application/json", "X-Relay-Token": env.RELAY_TOKEN };
  const signal = AbortSignal.timeout(RELAY_TIMEOUT_MS);
  if (!hasBinding(env)) {
    // Dev without the binding: plain internet fetch to the forum.
    return fetch(RELAY_ORIGIN + path, { method: "POST", headers, body: JSON.stringify(body), signal });
  }
  // Production: direct worker-to-worker invocation, no edge routing.
  const request = new Request(RELAY_INTERNAL_ORIGIN + path, {
    method: "POST",
    // The calling worker's convenience stamp: the forum keys its shared
    // throttle buckets per-worker on this slug. NOT an auth boundary — the
    // token above is the whole auth; the slug never picks up authority.
    headers: { ...headers, "X-Relay-Worker": "accounts" },
    body: JSON.stringify(body),
  });
  return env.FORUM_WORKER.fetch(request, { signal });
}

async function relayCall(env, path, body) {
  if (!hasToken(env)) return null;
  try {
    const response = await relayFetch(env, path, body);
    return response.ok ? await response.json() : null;
  } catch {
    return null; // forum unreachable or not JSON — the credential path fails closed
  }
}

// The calls that change something or guess a code. Asked with an empty body:
// the forum checks the token first, then refuses the body with a 400 before
// it looks at any account, so 400 is the good answer and nothing is written.
const REFUSING_PATHS = ["/api/relay/password-set", "/api/relay/totp-verify", "/api/relay/session-revoke-all"];

function refusalWord(status) {
  if (status === 400) return "ok";
  return status === 403 ? "relay_token_refused" : "relay_forum_failing";
}

async function refusedAsPlanned(env, path) {
  const response = await relayFetch(env, path, {});
  await response.body?.cancel();
  return refusalWord(response.status);
}

// Is the relay usable? A refused empty body shows the token works on every
// call, and then a real question with a real "no" goes the whole way sign-in
// goes: a made-up name, new each time, that no account has. Every other
// result is a fixed word, safe to show: never the token, never what the forum
// said.
export async function relayStatus(env) {
  if (!hasToken(env)) return "relay_token_missing";
  if (!hasBinding(env)) return "relay_binding_missing";
  try {
    const words = await Promise.all(["/api/relay/password-verify", ...REFUSING_PATHS].map((path) => refusedAsPlanned(env, path)));
    const broken = words.find((word) => word !== "ok");
    if (broken) return broken;
  } catch {
    return "relay_forum_unreachable";
  }
  const madeUp = crypto.randomUUID().replaceAll("-", "");
  const answer = await relayVerify(env, "zz_" + madeUp.slice(0, 20), madeUp);
  return answer?.valid === false ? "ok" : "relay_forum_failing";
}

export async function relayVerify(env, username, password) {
  return relayCall(env, "/api/relay/password-verify", { username, password });
}

export async function relaySet(env, username, password) {
  return relayCall(env, "/api/relay/password-set", { username, password });
}

export async function relayRevokeAll(env, userId) {
  return relayCall(env, "/api/relay/session-revoke-all", { userId: Number(userId) });
}

export async function relayTotpVerify(env, userId, code) {
  return relayCall(env, "/api/relay/totp-verify", { userId: Number(userId), code });
}
