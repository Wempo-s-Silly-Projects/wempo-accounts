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

// Service-binding caller checks, shared by every named entrypoint this
// worker exports. Two facts must BOTH hold before a call is served:
//   1. ctx.props.caller names a known caller. Props are set in the CALLER's
//      wrangler config by whoever deploys it; they never come from a
//      request header, and named entrypoints are never routed from the
//      public internet.
//   2. The request's key header matches one of that caller's accepted keys.
//      The callee env var holds a space-separated list, so a rotation is
//      "add the new key, switch the caller, drop the old key" with no failed
//      calls in between. A key works only with its own caller's props.
// Then the path must be known (404) and inside that caller's scope (403).
// Order: unknown caller 403 → key env missing 503 → wrong key 403 →
// unknown path 404 → out-of-scope path 403. Keys are never logged or echoed.
import { equalConstantTime } from "./crypto.mjs";
import { HttpError } from "./http.mjs";

// A key shorter than this is never accepted, on either side of the compare.
export const MIN_SERVICE_KEY_LENGTH = 32;

// The accepted keys from one env value: whitespace-separated, short entries
// dropped (a short key in config is a config fault, never a pass).
export function acceptedKeys(value) {
  if (typeof value !== "string") return [];
  return value.split(/\s+/).filter((key) => key.length >= MIN_SERVICE_KEY_LENGTH);
}

// Constant-time membership: every accepted key is compared, no early exit,
// so the answer's timing does not depend on which entry matched.
export function keyMatches(presented, keys) {
  if (typeof presented !== "string" || presented.length < MIN_SERVICE_KEY_LENGTH) return false;
  let matched = false;
  for (const key of keys) {
    if (equalConstantTime(presented, key)) matched = true;
  }
  return matched;
}

// policy: { header, callers: { <caller>: { keysEnv, scopes: [path, …] } }, paths: [path, …] }
// Returns the caller name, or throws the HttpError the contract names.
export function authorizeServiceCall(request, env, ctx, path, policy) {
  const props = ctx && ctx.props && typeof ctx.props === "object" ? ctx.props : {};
  const caller = typeof props.caller === "string" ? props.caller : "";
  const entry = Object.prototype.hasOwnProperty.call(policy.callers, caller) ? policy.callers[caller] : null;
  if (!entry) throw new HttpError(403, "This caller is not allowed here.");

  const keys = acceptedKeys(env ? env[entry.keysEnv] : undefined);
  if (keys.length === 0) throw new HttpError(503, "This service is not configured.");

  const presented = request.headers.get(policy.header) || "";
  if (!keyMatches(presented, keys)) throw new HttpError(403, "This caller is not allowed here.");

  if (policy.paths.indexOf(path) < 0) throw new HttpError(404, "Not found.");
  if (entry.scopes.indexOf(path) < 0) throw new HttpError(403, "This caller is not allowed to do that.");
  return caller;
}
