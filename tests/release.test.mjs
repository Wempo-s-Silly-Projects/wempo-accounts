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

// release.mjs with a pretend forum repository on this disk. The real train is
// never fetched and nothing is ever deployed from here.
import { after, before, test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";

import { EXIT, FORUM_COMMIT, FORUM_REPO, release, run } from "../release.mjs";

const RELEASE = new URL("../release.mjs", import.meta.url);
let home;
let forum;
let root;
let first;
let second;

function git(...args) {
  const identity = ["-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false"];
  return execFileSync("git", [...identity, ...args], { cwd: forum, encoding: "utf8" }).trim();
}

function commit(train) {
  writeFileSync(join(forum, "scripts", "release", "deploy.ts"), train);
  git("add", ".");
  git("commit", "--quiet", "-m", "train");
  return git("rev-parse", "HEAD");
}

// Says what it was given, and answers with the exit code in PRETEND_EXIT.
const pretend = (which) => `import { pathToFileURL } from "node:url";
import { lent } from "wrangler";
const started: boolean = import.meta.url === pathToFileURL(process.argv[1] ?? "").href;
console.log(JSON.stringify({ which: "${which}", lent, started, cwd: process.cwd(), args: process.argv.slice(2) }));
process.exitCode = Number(process.env.PRETEND_EXIT ?? 0);
`;

before(() => {
  home = realpathSync(mkdtempSync(join(tmpdir(), "test-accounts-release-")));
  forum = join(home, "forum");
  root = join(home, "accounts");
  mkdirSync(join(forum, "scripts", "release"), { recursive: true });
  mkdirSync(join(root, "node_modules", "wrangler"), { recursive: true });
  writeFileSync(join(root, "node_modules", "wrangler", "package.json"), '{"name":"wrangler","type":"module","exports":"./index.js"}');
  writeFileSync(join(root, "node_modules", "wrangler", "index.js"), "export const lent = true;\n");
  git("init", "--quiet");
  writeFileSync(join(forum, "package.json"), '{"type":"module"}');
  first = commit(pretend("first"));
  second = commit(pretend("second"));
});
after(() => rmSync(home, { recursive: true, force: true }));

const leftovers = () => readdirSync(tmpdir()).filter((name) => name.startsWith("accounts-release-"));

// Real git and the real pretend train; only what the train prints is caught.
async function ride(options = {}) {
  const asked = [];
  const lines = [];
  let said = null;
  const watching = async (command, args, how) => {
    asked.push({ command, args, how });
    const result = await run(command, args, { ...how, capture: true });
    if (command === process.execPath) said = JSON.parse(result.output);
    return result;
  };
  const code = await release({ args: [], root, repo: forum, commit: second, run: watching, print: (line) => lines.push(line), ...options });
  return { code, asked, said, text: lines.join("\n") };
}

test("it runs the pinned train on this checkout with our wrangler, and cleans up", async () => {
  const earlier = leftovers();
  const { code, said } = await ride({ args: ["--by-hand"] });
  assert.equal(code, 0);
  assert.deepEqual(said, { which: "second", lent: true, started: true, cwd: root, args: ["--app", "accounts", "--root", root, "--by-hand"] });
  assert.deepEqual(leftovers(), earlier);
  assert.ok(existsSync(join(root, "node_modules", "wrangler", "index.js")), "our node_modules are only lent");
});

test("the pin decides which train runs, not the newest commit", async () => {
  assert.equal((await ride({ commit: first })).said.which, "first");
});

test("the train's exit code is ours, and pnpm's -- is dropped", async () => {
  for (const code of [1, 2]) {
    assert.equal((await ride({ env: { ...process.env, PRETEND_EXIT: String(code) } })).code, code);
  }
  assert.deepEqual((await ride({ args: ["--", "--doctor"] })).said.args.slice(4), ["--doctor"]);
});

test("git never sees the Cloudflare token, the train does", async () => {
  const { asked } = await ride({ env: { ...process.env, CLOUDFLARE_API_TOKEN: "pretend", GIT_DIR: "/nowhere" } });
  assert.equal(asked.at(-1).how.env.CLOUDFLARE_API_TOKEN, "pretend");
  for (const { how } of asked.slice(0, -1)) {
    assert.equal(how.env.CLOUDFLARE_API_TOKEN, undefined);
    assert.equal(how.env.GIT_DIR, undefined);
  }
});

test("nothing runs without a full SHA, without wrangler, or for another app or folder", async () => {
  const wrong = [
    [{ commit: "" }, /full commit SHA/],
    [{ commit: "main" }, /full commit SHA/],
    [{ commit: second.slice(0, 12) }, /full commit SHA/],
    [{ root: forum }, /pnpm install/],
    [{ args: ["--app", "forum"] }, /always releases Accounts/],
    [{ args: ["--root=/"] }, /always releases Accounts/],
  ];
  for (const [options, reason] of wrong) {
    const { code, asked, text } = await ride(options);
    assert.equal(code, EXIT.stopped);
    assert.match(text, reason);
    assert.deepEqual(asked, []);
  }
});

test("a commit that isn't there stops it, after three tries", async () => {
  const { code, text, asked } = await ride({ commit: "0".repeat(40) });
  assert.equal(code, EXIT.stopped);
  assert.match(text, /couldn't be fetched/);
  assert.equal(asked.filter(({ args }) => args[0] === "fetch").length, 3);
});

test("a stop signal while fetching stops everything, without another try", async () => {
  const endings = [
    { code: null, signal: "SIGTERM", stopped: true },
    { code: 0, signal: null, stopped: true },
    { code: null, signal: "SIGTERM", stopped: false },
  ];
  for (const result of endings) {
    const steps = [];
    const { code, text } = await ride({
      run: async (command, args, how) => {
        steps.push(args[0]);
        return args[0] === "fetch" ? { output: "", ...result } : run(command, args, { ...how, capture: true });
      },
    });
    assert.equal(code, EXIT.stopped);
    assert.match(text, /interrupted|took too long/);
    assert.deepEqual(steps, ["init", "fetch"]);
  }
});

test("another commit than the one we asked for never runs", async () => {
  const ran = [];
  const lying = async (command, args, how) => {
    ran.push(command);
    return run(command, args.map((arg) => (arg === second ? first : arg)), { ...how, capture: true });
  };
  const { code, text } = await ride({ run: lying });
  assert.equal(code, EXIT.stopped);
  assert.match(text, /asked for the release train at .* and got /);
  assert.ok(!ran.includes(process.execPath));
});

test("a train that was killed is never reported as fine", async () => {
  const killed = async (command, args, how) => (command === process.execPath
    ? { code: null, signal: "SIGKILL", output: "" }
    : run(command, args, { ...how, capture: true }));
  const { code, text } = await ride({ run: killed });
  assert.equal(code, EXIT.look);
  assert.match(text, /look at the live site right now/);
});

test("a stop signal reaches the train, and we wait until it has cleaned up", async () => {
  const train = `process.on("SIGTERM", () => setTimeout(() => { console.log("rolled back"); process.exit(1); }, 200));
setInterval(() => {}, 1000); console.log("riding");`;
  const script = `import { run } from ${JSON.stringify(RELEASE.href)};
const { code } = await run(process.execPath, ["-e", ${JSON.stringify(train)}]); console.log("ended " + code); process.exitCode = code;`;
  const child = spawn(process.execPath, ["--input-type=module", "-e", script], { stdio: ["ignore", "pipe", "inherit"] });
  let output = "";
  child.stdout.setEncoding("utf8").on("data", (chunk) => {
    output += chunk;
    if (chunk.includes("riding")) child.kill("SIGTERM");
  });
  const code = await new Promise((done) => { child.once("close", done); });
  assert.equal(code, 1);
  assert.equal(output, "riding\nrolled back\nended 1\n");
});

test("the deploy script is the train, and the pin is empty or a full SHA of the forum", () => {
  assert.match(FORUM_COMMIT, /^(?:[0-9a-f]{40})?$/);
  assert.equal(FORUM_REPO, "https://github.com/Wempo-s-Silly-Projects/wempos-forum.git");
  assert.notEqual(pathToFileURL(process.argv[1]).href, RELEASE.href);
  const { scripts } = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8"));
  assert.equal(scripts.deploy, "node release.mjs");
});
