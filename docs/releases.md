# How a release goes out

`pnpm run deploy` puts a version of Accounts live in steps:

1. **Gate.** The commit contains what's live, its `Tests` workflow is green,
   the worker name, address and database are the live ones, and new migrations
   only add things. It waits a few minutes for the tests, because the push to
   `main` starts them and the release at the same moment.
2. **Upload.** Cloudflare gets the new version. Nobody is sent to it yet.
3. **Smoke test at 0%.** The new version is checked from outside: the build
   stamp, the relay to the forum, the migrations, sign-in, registration,
   single sign-on, the page and every script behind it.
4. **100%, watched.** Everyone gets it, the same test runs again, and it's
   watched for three minutes.

If anything fails, the old version is put back by itself. The exit code is `0`
for shipped, `1` for stopped or rolled back, and `2` when somebody has to look
at the live site right now.

## Where the code is

The release train is the forum's: `scripts/release/` in
[wempos-forum](https://github.com/Wempo-s-Silly-Projects/wempos-forum).
`release.mjs` fetches exactly one commit of that repository (`FORUM_COMMIT`)
into a temporary folder and runs it on this checkout, with the wrangler that
Accounts installs. To use a newer train, change `FORUM_COMMIT` to the full
SHA of a forum commit. While it's empty, every deploy stops before it starts.

It needs Node.js 22.18 or newer.

## Migrations

The train never touches the database. Apply a new migration first
(`apply-remote.sh`, run by the owner), then release the code that needs it.
The smoke test stops a release whose migrations aren't applied. Rolling back
brings back the code, never the database, so a migration may only add things
the live version can live with.

## What the smoke test asks

Three read-only routes exist for it (`api/version.mjs`):

| Route | Answer |
| --- | --- |
| `GET /api/version` | the version and the commit of this build |
| `GET /api/version/schema` | the names of the migrations applied to the shared database |
| `GET /api/version/relay` | `{"relay":"ok"}` when the forum accepts our relay token on every relay call and answers a sign-in question for a made-up name with "no"; otherwise a 503 with `relay_token_missing`, `relay_token_refused`, `relay_binding_missing`, `relay_forum_failing` or `relay_forum_unreachable` |

The last one is there because sign-in answers "The username or password is
incorrect" for a broken relay too. From outside, nobody could tell the
difference.

## The first release with the train

The gate compares the new commit with the live one, and it reads the live one
from the build stamp. A version that went live without the train has none, so
the gate stops. For that one release, set the build variable
`RELEASE_LIVE_COMMIT` to the full SHA of the commit that is live. Take it out
again afterwards; a stamp always wins over it.

## By hand

```bash
pnpm run deploy --doctor    # what this API token may do; changes nothing
pnpm run deploy --by-hand   # a real release from your own machine
```

Both want `CLOUDFLARE_API_TOKEN` and `CLOUDFLARE_ACCOUNT_ID` in the
environment.

To go back to an earlier version, use a checkout of the forum with the same
two variables set. It shows what it would do; `--yes` does it:

```bash
node scripts/release/rollback.ts --app accounts
```

The Cloudflare dashboard can do the same: the `accounts` Worker,
**Deployments**, pick the old version, **Rollback**. Either way, revert the bad
commit on `main` afterwards, or the next push puts it back live.

Never run wrangler's own deploy: it sends every visitor to the
new version at once, untested, and without the build stamp the next release
needs.
