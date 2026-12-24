import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import {
  existsSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync,
  symlinkSync, utimesSync, writeFileSync,
} from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import {
  FileLockError, acquireFileLock, acquireFileLockSync, inspectFileLock,
  withFileLock, withFileLockSync,
} from "../runtime/file-lock.js";

const root = path.dirname(path.dirname(fileURLToPath(import.meta.url)));

function tempDir(t) {
  const dir = mkdtempSync(path.join(os.tmpdir(), "airlock-lock-test-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
}

test("acquire, inspect, and release round trip", async (t) => {
  const lockPath = path.join(tempDir(t), "approval.lock");
  assert.equal(inspectFileLock(lockPath), null);
  const handle = await acquireFileLock(lockPath, { ownerLabel: "approval 1" });
  assert.equal(handle.isHeld(), true);
  handle.assertHeld();
  const info = inspectFileLock(lockPath);
  assert.equal(info.locked, true);
  assert.equal(info.pid, process.pid);
  assert.equal(info.ownerLabel, "approval 1");
  assert.ok(!JSON.stringify(info).includes(handle.ownerToken),
    "inspect never exposes the owner token");
  assert.equal(statSync(lockPath).mode & 0o777, 0o600);
  assert.equal(handle.release(), true);
  assert.equal(existsSync(lockPath), false);
  assert.equal(handle.release(), false, "second release is a no-op");
});

test("a held lock blocks a second acquirer until timeout", async (t) => {
  const lockPath = path.join(tempDir(t), "approval.lock");
  const first = await acquireFileLock(lockPath);
  await assert.rejects(
    () => acquireFileLock(lockPath, { timeoutMs: 120 }),
    (err) => err instanceof FileLockError && err.code === "LOCK_TIMEOUT" &&
      /held by pid/.test(err.message));
  assert.throws(
    () => acquireFileLockSync(lockPath),
    (err) => err.code === "LOCK_TIMEOUT");
  first.release();
  const second = acquireFileLockSync(lockPath);
  second.release();
});

test("a waiting acquirer proceeds after release", async (t) => {
  const lockPath = path.join(tempDir(t), "approval.lock");
  const first = await acquireFileLock(lockPath);
  const waiting = acquireFileLock(lockPath, { timeoutMs: 5000 });
  setTimeout(() => first.release(), 80);
  const second = await waiting;
  assert.equal(second.isHeld(), true);
  second.release();
});

test("only the owner token can release", async (t) => {
  const dir = tempDir(t);
  const lockPath = path.join(dir, "approval.lock");
  const handle = await acquireFileLock(lockPath);
  // Simulate a different holder taking over the file contents.
  const record = JSON.parse(readFileSync(lockPath, "utf8"));
  writeFileSync(lockPath, `${JSON.stringify({ ...record, token: "someone-else" })}\n`);
  assert.equal(handle.isHeld(), false);
  assert.throws(() => handle.assertHeld(), (err) => err.code === "LOCK_NOT_HELD");
  assert.throws(() => handle.release(), (err) => err.code === "LOCK_NOT_OWNER");
  assert.equal(existsSync(lockPath), true, "failed release deletes nothing");
});

test("withFileLock releases on success and on throw", async (t) => {
  const lockPath = path.join(tempDir(t), "approval.lock");
  const value = await withFileLock(lockPath, { timeoutMs: 1000 }, async (handle) => {
    handle.assertHeld();
    return 42;
  });
  assert.equal(value, 42);
  assert.equal(existsSync(lockPath), false);
  await assert.rejects(
    () => withFileLock(lockPath, {}, async () => { throw new Error("boom"); }),
    /boom/);
  assert.equal(existsSync(lockPath), false);
  const syncValue = withFileLockSync(lockPath, {}, () => "sync");
  assert.equal(syncValue, "sync");
  assert.equal(existsSync(lockPath), false);
});

test("a stale lock is never stolen by default, and is broken only when staleMs opts in", async (t) => {
  const lockPath = path.join(tempDir(t), "approval.lock");
  const crashed = await acquireFileLock(lockPath);
  const longAgo = new Date(Date.now() - 60000);
  utimesSync(lockPath, longAgo, longAgo);

  // Default: age alone never breaks a lock.
  await assert.rejects(
    () => acquireFileLock(lockPath, { timeoutMs: 60 }),
    (err) => err.code === "LOCK_TIMEOUT");
  // A staleMs larger than the lock age does not break it either.
  await assert.rejects(
    () => acquireFileLock(lockPath, { timeoutMs: 60, staleMs: 120000 }),
    (err) => err.code === "LOCK_TIMEOUT");

  const next = await acquireFileLock(lockPath, { staleMs: 1000 });
  assert.equal(next.isHeld(), true);
  assert.equal(crashed.isHeld(), false);
  assert.throws(() => crashed.release(), (err) => err.code === "LOCK_NOT_OWNER");
  assert.equal(next.isHeld(), true, "old owner release did not delete the new lock");
  next.release();
});

test("touch keeps a live lock from going stale", async (t) => {
  const lockPath = path.join(tempDir(t), "approval.lock");
  const handle = await acquireFileLock(lockPath);
  const longAgo = new Date(Date.now() - 60000);
  utimesSync(lockPath, longAgo, longAgo);
  handle.touch();
  await assert.rejects(
    () => acquireFileLock(lockPath, { timeoutMs: 60, staleMs: 1000 }),
    (err) => err.code === "LOCK_TIMEOUT");
  handle.release();
});

test("heartbeat keeps a lock fresh and stops after release", async (t) => {
  const lockPath = path.join(tempDir(t), "approval.lock");
  const handle = await acquireFileLock(lockPath, { heartbeatMs: 30 });
  const longAgo = new Date(Date.now() - 60000);
  utimesSync(lockPath, longAgo, longAgo);
  await new Promise((resolve) => setTimeout(resolve, 90));
  await assert.rejects(
    () => acquireFileLock(lockPath, { timeoutMs: 60, staleMs: 1000 }),
    (err) => err.code === "LOCK_TIMEOUT");
  handle.release();
  assert.equal(existsSync(lockPath), false);
});

test("a symlink at the lock path fails closed and is left alone", async (t) => {
  const dir = tempDir(t);
  const target = path.join(dir, "target.txt");
  const lockPath = path.join(dir, "approval.lock");
  writeFileSync(target, "keep me");
  symlinkSync(target, lockPath);
  await assert.rejects(
    () => acquireFileLock(lockPath, { staleMs: 1 }),
    (err) => err.code === "LOCK_PATH_NOT_FILE");
  assert.equal(readFileSync(target, "utf8"), "keep me");
});

function writeChild(dir, source) {
  const file = path.join(dir, "child.mjs");
  writeFileSync(file, source, "utf8");
  return file;
}

function runChild(file, args) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [file, ...args],
      { stdio: ["ignore", "pipe", "pipe"] });
    let out = "";
    let err = "";
    child.stdout.on("data", (d) => { out += d; });
    child.stderr.on("data", (d) => { err += d; });
    child.on("error", reject);
    child.on("close", (code) => resolve({ code, out, err }));
  });
}

test("cross-process race: exactly one winner, counter incremented exactly once", async (t) => {
  const dir = tempDir(t);
  const lockPath = path.join(dir, "approval.lock");
  const counterPath = path.join(dir, "counter.txt");
  const goPath = path.join(dir, "go");
  writeFileSync(counterPath, "0");
  const lockModule = pathToFileURL(path.join(root, "runtime", "file-lock.js")).href;
  const child = writeChild(dir, `
    import { existsSync, readFileSync, writeFileSync } from "node:fs";
    import path from "node:path";
    import { acquireFileLock } from ${JSON.stringify(lockModule)};
    const [lockPath, counterPath, goPath] = process.argv.slice(2);
    writeFileSync(path.join(path.dirname(goPath), "ready-" + process.pid), "ready");
    while (!existsSync(goPath)) {
      await new Promise((resolve) => setTimeout(resolve, 2));
    }
    let handle;
    try {
      handle = await acquireFileLock(lockPath, { timeoutMs: 0 });
    } catch (err) {
      process.exit(err.code === "LOCK_TIMEOUT" ? 3 : 4);
    }
    // Hold briefly so every rival really contends, then increment once.
    await new Promise((resolve) => setTimeout(resolve, 200));
    handle.assertHeld();
    const value = Number(readFileSync(counterPath, "utf8"));
    writeFileSync(counterPath, String(value + 1));
    handle.release();
    process.exit(0);
  `);
  const racers = Array.from({ length: 12 }, () =>
    runChild(child, [lockPath, counterPath, goPath]));
  // Wait until every racer is at the barrier, then release them together,
  // so no late starter can acquire after the winner has released.
  const barrierDeadline = Date.now() + 15000;
  while (readdirSync(dir).filter((name) => name.startsWith("ready-")).length < 12) {
    if (Date.now() > barrierDeadline) throw new Error("racers never reached the barrier");
    await new Promise((resolve) => setTimeout(resolve, 10));
  }
  writeFileSync(goPath, "go");
  const results = await Promise.all(racers);
  const winners = results.filter((r) => r.code === 0);
  const losers = results.filter((r) => r.code === 3);
  assert.equal(winners.length, 1,
    `exactly one winner, got codes ${results.map((r) => r.code).join(",")} ` +
    `stderr: ${results.map((r) => r.err).join(" | ")}`);
  assert.equal(losers.length, 11);
  assert.equal(readFileSync(counterPath, "utf8"), "1",
    "counter incremented exactly once");
  assert.equal(existsSync(lockPath), false, "winner released the lock");
});

test("cross-process waiting lock serializes a shared counter with no lost updates", async (t) => {
  const dir = tempDir(t);
  const lockPath = path.join(dir, "approval.lock");
  const counterPath = path.join(dir, "counter.txt");
  writeFileSync(counterPath, "0");
  const lockModule = pathToFileURL(path.join(root, "runtime", "file-lock.js")).href;
  const child = writeChild(dir, `
    import { readFileSync, writeFileSync } from "node:fs";
    import { withFileLock } from ${JSON.stringify(lockModule)};
    const [lockPath, counterPath] = process.argv.slice(2);
    await withFileLock(lockPath, { timeoutMs: 15000 }, async (handle) => {
      const value = Number(readFileSync(counterPath, "utf8"));
      await new Promise((resolve) => setTimeout(resolve, 25));
      handle.assertHeld();
      writeFileSync(counterPath, String(value + 1));
    });
  `);
  const workers = Array.from({ length: 10 }, () =>
    runChild(child, [lockPath, counterPath]));
  const results = await Promise.all(workers);
  assert.deepEqual(results.map((r) => r.code), Array(10).fill(0),
    results.map((r) => r.err).join(" | "));
  assert.equal(readFileSync(counterPath, "utf8"), "10",
    "every increment landed exactly once, none lost");
});
