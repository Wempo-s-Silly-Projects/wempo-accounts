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

// `pnpm run deploy`: puts this checkout live with the forum's release train.
//
// The train lives in the forum's repository (scripts/release/). This file
// fetches exactly one commit of it, FORUM_COMMIT, into a temporary folder and
// runs it on this checkout, so there is one train to fix and not two copies.
// The train uploads the new version, tests it while no visitor gets it, gives
// it to everyone, watches, and puts the old version back if something is off.
//
//   pnpm run deploy              what Workers Builds runs on `main`
//   pnpm run deploy --doctor     what may this API token do? Changes nothing
//   pnpm run deploy --by-hand    from your own machine
//
// To move to a newer train, change FORUM_COMMIT to a full commit SHA of the
// forum. Never a branch or a tag: those can change after somebody looked.
// Exit code: 0 shipped, 1 stopped or rolled back, 2 look at the live site now.
import { spawn } from "node:child_process";
import { existsSync } from "node:fs";
import { mkdtemp, realpath, rm, symlink } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

export const FORUM_REPO = "https://github.com/Wempo-s-Silly-Projects/wempos-forum.git";
// "" until the train is in the forum's repository; every deploy stops until
// a commit is filled in here.
export const FORUM_COMMIT = "";

const FULL_SHA = /^[0-9a-f]{40}$/;
const TRAIN = join("scripts", "release", "deploy.ts");
const FETCH_ATTEMPTS = 3;
const GIT_TIMEOUT_MS = 2 * 60_000;
const SIGNALS = ["SIGTERM", "SIGINT", "SIGHUP"];
export const EXIT = Object.freeze({ stopped: 1, look: 2 });

// Runs one program without a shell and shows what it prints. `capture` returns
// its output instead. The signals that would stop us go to the program: the
// train uses them to put the old version back before it ends.
export function run(command, args, { cwd, env, capture = false, timeout } = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(command, args, { cwd, env, timeout, stdio: ["ignore", capture ? "pipe" : "inherit", "inherit"] });
    let output = "";
    let stopped = false;
    child.stdout?.setEncoding("utf8").on("data", (chunk) => { output += chunk; });
    const pass = (signal) => {
      stopped = true;
      child.kill(signal);
    };
    for (const signal of SIGNALS) process.on(signal, pass);
    const finish = (settle) => (value) => {
      for (const signal of SIGNALS) process.off(signal, pass);
      settle(value);
    };
    child.once("error", finish(reject));
    child.once("close", (code, signal) => finish(resolve)({ code, signal, output, stopped }));
  });
}

// Trying again won't help: we were told to stop, or git took too long.
class Stop extends Error {}

// git gets no Cloudflare credentials, asks no questions, and isn't pointed at
// another repository by a hook's leftovers.
function gitEnv(env) {
  const kept = Object.entries(env).filter(([name]) => !/^(?:CLOUDFLARE_|CF_|GIT_DIR$|GIT_WORK_TREE$|GIT_INDEX_FILE$)/.test(name));
  return { ...Object.fromEntries(kept), GIT_TERMINAL_PROMPT: "0" };
}

async function git(tools, folder, ...args) {
  const { code, signal, output, stopped } = await tools.run("git", args, {
    cwd: folder, env: gitEnv(tools.env), capture: true, timeout: GIT_TIMEOUT_MS,
  });
  if (stopped) throw new Stop("interrupted while fetching the release train");
  if (signal) throw new Stop(`git ${args[0]} took too long`);
  if (code !== 0) throw new Error(`git ${args[0]} failed (${code})`);
  return output.trim();
}

async function fetchTrain(tools, folder) {
  const { repo, commit } = tools;
  await git(tools, folder, "init", "--quiet");
  for (let attempt = 1; ; attempt += 1) {
    try {
      await git(tools, folder, "fetch", "--quiet", "--depth=1", repo, commit);
      break;
    } catch (error) {
      if (error instanceof Stop) throw error;
      if (attempt === FETCH_ATTEMPTS) throw new Error(`the release train (${commit}) couldn't be fetched`, { cause: error });
    }
  }
  await git(tools, folder, "checkout", "--quiet", "--detach", "FETCH_HEAD");
  const got = await git(tools, folder, "rev-parse", "HEAD");
  if (got !== commit) throw new Error(`asked for the release train at ${commit} and got ${got || "nothing"}`);
  if (!existsSync(join(folder, TRAIN))) throw new Error(`the forum's commit ${commit} has no ${TRAIN}`);
}

function requireReady({ root, commit, args }) {
  if (!FULL_SHA.test(commit)) throw new Error("FORUM_COMMIT in release.mjs has to be a full commit SHA of the forum");
  if (!process.features.typescript) throw new Error("the release train needs Node.js 22.18 or newer");
  if (!existsSync(join(root, "node_modules", "wrangler"))) throw new Error("wrangler isn't installed; run pnpm install first");
  if (args.some((arg) => /^--(?:app|root)(?:=|$)/.test(arg))) throw new Error("this always releases Accounts from this folder");
}

// The train's only dependency is wrangler, and Accounts has its own. Lending
// it our node_modules saves installing everything the forum needs.
async function ride(tools, folder) {
  const { root, args, env } = tools;
  await symlink(join(root, "node_modules"), join(folder, "node_modules"), "dir");
  const { code, signal } = await tools.run(
    process.execPath, [join(folder, TRAIN), "--app", "accounts", "--root", root, ...args], { cwd: root, env },
  );
  if (code !== null) return code;
  tools.print(`The release train was killed (${signal}). Nobody knows which version is live: look at the live site right now.`);
  return EXIT.look;
}

export async function release(options) {
  const tools = {
    root: dirname(fileURLToPath(import.meta.url)), repo: FORUM_REPO, commit: FORUM_COMMIT,
    env: process.env, run, print: (line) => { process.stdout.write(`${line}\n`); }, ...options,
    // pnpm hands over the "--" of `pnpm run deploy -- --doctor`.
    args: options.args[0] === "--" ? options.args.slice(1) : options.args,
  };
  let folder;
  try {
    requireReady(tools);
    // The real path: the train compares it with its own to see it was started.
    folder = await realpath(await mkdtemp(join(tmpdir(), "accounts-release-")));
    await fetchTrain(tools, folder);
    return await ride(tools, folder);
  } catch (error) {
    tools.print(`STOPPED before anything changed: ${error.message}`);
    return EXIT.stopped;
  } finally {
    if (folder) await rm(folder, { recursive: true, force: true });
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  process.exitCode = await release({ args: process.argv.slice(2) });
}
