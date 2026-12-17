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

// The ?signout=1 sign-out land, gated. Ending the Accounts session is only
// done for a browser that a member site handed here: the referring page's
// ORIGIN must exactly equal one of the member origins below (an equality
// probe, never a contains/regex). Without the gate any web page could link a
// staffer to /?signout=1 and sign them out (logout CSRF). The referrer is
// read only for its origin; a missing or malformed one means "not a member
// site", and the visitor just gets the normal page (they can still press
// Sign out themselves). Keep this list in step with SSO_RETURN_ALLOWLIST in
// constants.mjs: the browser bundle can't import the server's constants.
export const SIGNOUT_REFERRER_ORIGINS = Object.freeze([
  "https://wempos-forum.com",
  "https://beta.wempos-forum.com",
  "https://chat.wempos-forum.com",
  "https://blog.wempos-forum.com",
]);

// isTrustedSignout(search, referrer) -> true only when the query asks for a
// sign-out AND the referrer's origin is an allowed member site.
export function isTrustedSignout(search, referrer) {
  if (!new URLSearchParams(search || "").has("signout")) return false;
  let origin;
  try {
    origin = new URL(String(referrer || "")).origin;
  } catch {
    return false;
  }
  return SIGNOUT_REFERRER_ORIGINS.includes(origin);
}
