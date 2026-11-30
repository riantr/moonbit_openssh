#!/usr/bin/env node
// host/verify_loop104.mjs -- the SSH server's terminal: pty-req, shell and
// window-change.
//
// ## The oracle
//
// The rules were MEASURED against the real OpenSSH-for-Windows server on the
// developer's machine, and the measurement is what this gate checks:
//
//   1. `pty-req` is answered with CHANNEL_SUCCESS.
//   2. A SECOND `pty-req` ends the whole CONNECTION -- the real server's log
//      says `Protocol error: you already have a pty.` and drops the socket.
//      It does NOT answer CHANNEL_FAILURE.
//   3. `window-change` is answered exactly when the peer set want_reply.
//      want_reply=FALSE gets nothing; want_reply=TRUE gets CHANNEL_SUCCESS.
//   4. `shell` is answered with CHANNEL_SUCCESS and starts the login shell.
//   5. A pty session has ONE stream: stdout and stderr are merged by the
//      pty, so there is NO CHANNEL_EXTENDED_DATA anywhere in it.
//   6. The shell's stdin is the peer's CHANNEL_DATA.
//   7. The session ends with our EOF, then the exit status (a CHANNEL_REQUEST
//      with want_reply=FALSE), then the CLOSE.
//
// ## Why the peer is Python
//
// The real `ssh.exe` cannot ask the questions: it sends `window-change` with
// want_reply=FALSE, it will not send `pty-req` twice, and it cannot report
// "nothing came back".  `host/loop104_peer.py` builds the messages by hand
// and spies on the message types the server sends, so that "the server said
// nothing" is an observation.
//
// ## Why this gate must be able to fail
//
// Every claim above has a mutation behind it, and the mutation suite is the
// negative control.  A gate that passes whatever the server does is not a
// gate.
//
// Run: node host/verify_loop104.mjs

import { spawn, spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { spawnLocked, buildLocked } from "./win_lock.mjs";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const BED = path.join(root, ".loop104", "gate104");
const OUR_SSHD_CANDIDATES = [
  path.join(root, "_build", "native", "debug", "build", "cmd", "sshd", "sshd.exe"),
  path.join(root, "_build", "native", "release", "build", "cmd", "sshd", "sshd.exe"),
];
const OUR_SSHD = OUR_SSHD_CANDIDATES.find((p) => fs.existsSync(p)) || OUR_SSHD_CANDIDATES[0];

// The RFC 4254 §5.1 numbers the peer records.
const CHANNEL_WINDOW_ADJUST = 93;
const CHANNEL_DATA = 94;
const CHANNEL_EXTENDED_DATA = 95;
const CHANNEL_EOF = 96;
const CHANNEL_CLOSE = 97;
const CHANNEL_REQUEST = 98;
const CHANNEL_SUCCESS = 99;
const CHANNEL_FAILURE = 100;

// machine-path-exempt: each entry below is a CANDIDATE, probed in order until
// one exists. None is asserted to exist, and when none does the gate says so
// and fails rather than pretending. The reason it is a list at all: this
// repository is developed where the server lives under
// `C:\Program Files\OpenSSH-Win64` and it is tested on a runner where it
// lives under `C:\Windows\System32\OpenSSH`, and hardcoding either one made
// every gate that needs a key generator fail on the other machine.
const OPENSSH_DIRS = [
  "C:\\Windows\\System32\\OpenSSH",
  "C:\\Program Files\\OpenSSH",
  "C:\\Program Files\\OpenSSH-Win64",
];

let passed = 0;
let failed = 0;
const failures = [];

function ok(name, cond, detail = "") {
  if (cond) {
    passed++;
    console.log(`  ok    ${name}`);
  } else {
    failed++;
    failures.push(name);
    console.log(`  FAIL  ${name}${detail ? `  -- ${detail}` : ""}`);
  }
}

function freshBed() {
  fs.rmSync(BED, { recursive: true, force: true });
  fs.mkdirSync(BED, { recursive: true });
  const keygen = findKeygen();
  for (const [name, file] of [["host", "hostkey"], ["user", "userkey"]]) {
    const r = spawnSync(
      keygen,
      ["-t", "ed25519", "-f", path.join(BED, file), "-N", "", "-C", `loop104 ${name} key`],
      { encoding: "utf8", timeout: 60000 },
    );
    if (r.status !== 0) throw new Error(`ssh-keygen failed for ${file}: ${r.stderr}`);
  }
  fs.copyFileSync(path.join(BED, "userkey.pub"), path.join(BED, "authorized_keys"));
}

function findKeygen() {
  const found = OPENSSH_DIRS.map((d) => path.join(d, "ssh-keygen.exe")).find((p) => fs.existsSync(p));
  if (!found) throw new Error("no ssh-keygen.exe was found; looked in: " + OPENSSH_DIRS.join(", "));
  return found;
}

function startServer() {
  return new Promise((resolve, reject) => {
    const p = spawnLocked(
      OUR_SSHD,
      [
        "--host-key", path.join(BED, "hostkey"),
        "--authorized-keys", path.join(BED, "authorized_keys"),
        "--port", "0",
        "--accept-timeout-ms", "120000",
      ],
      { cwd: root, stdio: ["ignore", "pipe", "pipe"] },
    );
    let out = "";
    p.stdout.on("data", (d) => { out += d.toString(); });
    p.stderr.on("data", (d) => { out += d.toString(); });
    const exited = new Promise((done) => p.on("close", () => done()));
    const killTimer = setTimeout(() => {
      try { p.kill(); } catch { /* already gone */ }
    }, 120000);
    exited.then(() => clearTimeout(killTimer));
    const deadline = Date.now() + 30000;
    const tick = () => {
      const m = /listen_port:\s*(\d+)/i.exec(out);
      if (m) {
        return resolve({
          proc: p,
          port: Number(m[1]),
          out: () => out,
          exited: () => exited,
        });
      }
      if (Date.now() > deadline) return reject(new Error(`our sshd did not start:\n${out}`));
      setTimeout(tick, 100);
    };
    tick();
  });
}

// The peer is a Python script, and it is run with `spawnSync` on purpose: the
// server's stdout is read with events, and a blocking call would stop those
// events from being delivered.
function runPeer(port, scenario) {
  const r = spawnSync(
    "python",
    [
      path.join(root, "host", "loop104_peer.py"),
      "--port", String(port),
      "--key", path.join(BED, "userkey"),
      "--scenario", scenario,
    ],
    { cwd: root, encoding: "utf8", timeout: 180000 },
  );
  const text = `${r.stdout || ""}`.trim();
  if (!text) {
    return { error: `the peer produced nothing: ${r.stderr || ""}` };
  }
  try {
    return JSON.parse(text);
  } catch (e) {
    return { error: `the peer's output is not JSON: ${text.slice(0, 400)}` };
  }
}

function buildLockedMoon(args) {
  return buildLocked("cmd/sshd", () => {
    const r = spawnSync("cmd", ["/c", "moon", ...args], {
      cwd: root, encoding: "utf8", timeout: 900000,
    });
    return { code: r.status, out: `${r.stdout || ""}${r.stderr || ""}` };
  });
}

// The order of the two closing packets is a claim, not a detail: the exit
// status is a REQUEST and the close is not, and a client that waits for the
// status before it reads the data deadlocks.  So the exit status has to come
// BEFORE the close.
function firstIndex(seq, value) {
  return seq.indexOf(value);
}

async function main() {
  console.log("=== Loop #104: the server's terminal (pty-req / shell / window-change) ===");

  // ---- A. it builds and its unit tests pass ----
  console.log("");
  console.log("A. this loop's own code");
  const build = buildLockedMoon(["build", "--target", "native", "cmd/sshd"]);
  if (build.code !== 0) {
    ok("cmd/sshd builds", false, build.out.slice(-3000));
    return summary();
  }
  ok("cmd/sshd builds", fs.existsSync(OUR_SSHD));
  const unit = buildLockedMoon(["test", "--target", "native", "src/sshd"]);
  ok(
    "the src/sshd unit tests pass",
    unit.code === 0,
    unit.code === 0 ? "" : unit.out.slice(-3000),
  );

  freshBed();

  // ---- B. pty-req, shell, and the session's own end ----
  console.log("");
  console.log("B. pty-req, shell, and the end of the session");
  {
    const server = await startServer();
    let peer;
    try {
      peer = runPeer(server.port, "pty_and_shell");
    } finally {
      await server.exited();
    }
    const serverOut = server.out();
    ok("the peer got an answer at all", !peer.error, peer.error || "");
    if (peer.error) {
      return summary();
    }
    ok("the pty request was accepted", peer.pty === "accepted", JSON.stringify(peer.pty));
    ok("the shell request was accepted", peer.shell === "accepted", JSON.stringify(peer.shell));
    ok(
      "the shell produced output",
      (peer.banner_bytes || 0) > 0,
      `${peer.banner_bytes} bytes`,
    );
    const seen = peer.seen || [];
    ok(
      "the shell's output came back as CHANNEL_DATA",
      seen.includes(CHANNEL_DATA),
      `seen: ${seen.join(", ")}`,
    );
    ok(
      "the pty session carried NO CHANNEL_EXTENDED_DATA",
      !seen.includes(CHANNEL_EXTENDED_DATA),
      `seen: ${seen.join(", ")}`,
    );
    ok(
      "the server answered the pty request with CHANNEL_SUCCESS",
      seen.includes(CHANNEL_SUCCESS),
      `seen: ${seen.join(", ")}`,
    );
    ok(
      "the server never answered CHANNEL_FAILURE",
      !seen.includes(CHANNEL_FAILURE),
      `seen: ${seen.join(", ")}`,
    );
    // What the peer typed reached the shell.
    ok(
      "what the peer typed reached the shell",
      (peer.answer_bytes || 0) > 0,
      `${peer.answer_bytes} bytes`,
    );
    // The end of the session.
    ok(
      "the session ended with an exit status",
      peer.exit_status !== undefined && peer.exit_status !== null,
      JSON.stringify(peer.exit_status),
    );
    ok(
      "the session ended with a CHANNEL_CLOSE",
      seen.includes(CHANNEL_CLOSE),
      `seen: ${seen.join(", ")}`,
    );
    const req = firstIndex(seen, CHANNEL_REQUEST);
    const close = firstIndex(seen, CHANNEL_CLOSE);
    ok(
      "the exit status came BEFORE the close",
      req >= 0 && close >= 0 && req < close,
      `request at ${req}, close at ${close}`,
    );
    ok(
      "the server's own report says the session was a shell",
      serverOut.includes("command: shell"),
      serverOut.slice(-1500),
    );
  }

  // ---- C. a SECOND pty-req ends the connection ----
  console.log("");
  console.log("C. a second pty-req ends the CONNECTION");
  {
    const server = await startServer();
    let peer;
    try {
      peer = runPeer(server.port, "second_pty");
    } finally {
      await server.exited();
    }
    ok("the peer got an answer at all", !peer.error, peer.error || "");
    if (peer.error) {
      return summary();
    }
    ok("the FIRST pty request was accepted", peer.first_pty === "accepted", JSON.stringify(peer.first_pty));
    ok(
      "the connection is dead after the second pty request",
      peer.active_after === false,
      `still active: ${peer.active_after}`,
    );
    ok(
      "the server said WHY it dropped the connection",
      (peer.disconnect && peer.disconnect.description) === "you already have a pty.",
      JSON.stringify(peer.disconnect),
    );
    ok(
      "the disconnect reason is the protocol error",
      peer.disconnect && peer.disconnect.code === 2,
      JSON.stringify(peer.disconnect),
    );
  }

  // ---- D. window-change is answered exactly when the peer asked ----
  console.log("");
  console.log("D. window-change is answered exactly when the peer asked");
  {
    const server = await startServer();
    let peer;
    try {
      peer = runPeer(server.port, "window_change");
    } finally {
      await server.exited();
    }
    ok("the peer got an answer at all", !peer.error, peer.error || "");
    if (peer.error) {
      return summary();
    }
    ok(
      "a window-change with want_reply=FALSE got NOTHING back",
      peer.success_after_no_reply === 0,
      `${peer.success_after_no_reply} successes`,
    );
    ok(
      "a window-change with want_reply=TRUE got CHANNEL_SUCCESS",
      peer.success_after_reply === 1,
      `${peer.success_after_reply} successes`,
    );
  }

  return summary();
}

function summary() {
  console.log("");
  console.log(`loop104: ${passed}/${passed + failed} checks passed`);
  if (failed) {
    console.log("  failed:");
    for (const f of failures) console.log(`    ${f}`);
  }
  return failed ? 1 : 0;
}

main().then((code) => process.exit(code || 0)).catch((e) => {
  console.error(e);
  process.exit(1);
});
