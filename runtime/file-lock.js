// Atomic cross-process file lock for short critical sections such as
// deciding a held approval exactly once.
//
// How it works: the lock is a file created with the exclusive "wx" flag,
// which the filesystem grants to exactly one process. The file contains a
// random owner token, the owner pid, and timestamps. Only the handle that
// holds the matching token may release the lock; a release attempt by
// anyone else fails and leaves the lock in place.
//
// Stale locks: a crashed holder leaves the file behind. By default this
// module never steals a lock, because age alone cannot prove the holder is
// dead. Stealing is opt-in through staleMs: a lock whose file has not been
// touched for longer than staleMs may be broken. Holders of long critical
// sections should call touch() (or set heartbeatMs) to keep the lock fresh,
// and should call assertHeld() immediately before committing, so a holder
// whose lock was broken fails instead of committing alongside a new holder.
//
// Residual race, stated plainly: breaking a stale lock and releasing a lock
// both move the lock file aside and verify its identity before deleting it,
// restoring it if a different lock was moved by mistake. There remains a
// narrow window in which a third process can create a new lock while a
// moved-aside fresh lock cannot be restored. That window only exists when
// stale stealing is enabled or a lock is released after being stolen, and
// assertHeld() before commit is the guard that keeps it from becoming a
// double commit. Without staleMs, acquisition is exactly one winner.
//
// The lock file is created mode 0600. The owner token is a proof of
// ownership, not a credential, but it should still not be logged.

import {
  closeSync, existsSync, fsyncSync, fstatSync, futimesSync, linkSync,
  lstatSync, mkdirSync, openSync, readFileSync, renameSync, unlinkSync,
  writeSync,
} from "node:fs";
import path from "node:path";
import { randomBytes } from "node:crypto";

export class FileLockError extends Error {
  constructor(code, message) {
    super(message);
    this.name = "FileLockError";
    this.code = code;
  }
}

const DEFAULT_POLL_MS = 10;

function validateOptions(options) {
  const opts = {
    timeoutMs: 0,
    staleMs: null,
    pollMs: DEFAULT_POLL_MS,
    heartbeatMs: null,
    ownerLabel: null,
    createParent: true,
    ...options,
  };
  for (const field of ["timeoutMs", "pollMs"]) {
    if (!Number.isFinite(opts[field]) || opts[field] < 0) {
      throw new FileLockError("LOCK_INVALID_OPTION",
        `File lock option "${field}" must be a non-negative number.`);
    }
  }
  if (opts.pollMs === 0) opts.pollMs = DEFAULT_POLL_MS;
  for (const field of ["staleMs", "heartbeatMs"]) {
    if (opts[field] !== null && (!Number.isFinite(opts[field]) || opts[field] <= 0)) {
      throw new FileLockError("LOCK_INVALID_OPTION",
        `File lock option "${field}" must be null or a positive number.`);
    }
  }
  if (opts.ownerLabel !== null) {
    if (typeof opts.ownerLabel !== "string" || /[\r\n\0]/.test(opts.ownerLabel)) {
      throw new FileLockError("LOCK_INVALID_OPTION",
        `File lock option "ownerLabel" must be a single-line string.`);
    }
    opts.ownerLabel = opts.ownerLabel.slice(0, 120);
  }
  return opts;
}

function resolveLockPath(lockPath) {
  if (typeof lockPath !== "string" || !lockPath.trim() || lockPath.includes("\0")) {
    throw new FileLockError("LOCK_INVALID_PATH", "File lock path must be a non-empty string.");
  }
  return path.resolve(lockPath);
}

// Snapshot the current lock file without following a symlink. Returns null
// when no lock file exists. A symlink at the lock path is reported, never
// followed, stolen, or deleted: it is either an operator mistake or an
// attack, and both should stop the caller rather than be cleaned up here.
function snapshot(lockPath) {
  let stat;
  try {
    stat = lstatSync(lockPath);
  } catch (err) {
    if (err.code === "ENOENT") return null;
    throw err;
  }
  if (stat.isSymbolicLink() || !stat.isFile()) {
    return { kind: stat.isSymbolicLink() ? "symlink" : "not-a-file", stat };
  }
  let record = null;
  try {
    record = JSON.parse(readFileSync(lockPath, "utf8"));
  } catch {
    // A holder may have created the file a moment ago and not written the
    // record yet, or a crashed holder left a partial record. Either way the
    // lock is treated as held; only its age can make it stale.
    record = null;
  }
  return { kind: "file", stat, record };
}

function describeHolder(snap) {
  if (!snap) return "no lock file";
  if (snap.kind !== "file") return `a ${snap.kind} at the lock path`;
  const pid = snap.record && Number.isInteger(snap.record.pid) ? snap.record.pid : null;
  const ageMs = Math.max(0, Date.now() - snap.stat.mtimeMs);
  return `pid ${pid ?? "unknown"}, lock age ${Math.round(ageMs)} ms`;
}

// Move the lock file aside and verify it is the exact file the caller meant
// to remove (same device, inode, and owner token). If a different lock was
// moved by mistake, restore it with a hard link, which fails rather than
// overwriting if yet another lock has appeared. Returns true when the
// intended file was removed.
function removeIfMatches(lockPath, expected) {
  const aside = `${lockPath}.removing-${process.pid}-${randomBytes(8).toString("hex")}`;
  try {
    renameSync(lockPath, aside);
  } catch (err) {
    if (err.code === "ENOENT") return false;
    throw err;
  }
  const moved = snapshot(aside);
  const matches = moved && moved.kind === "file" &&
    moved.stat.dev === expected.dev && moved.stat.ino === expected.ino &&
    ((moved.record && moved.record.token) || null) === (expected.token || null);
  if (matches) {
    unlinkSync(aside);
    return true;
  }
  // We moved somebody else's fresh lock. Put it back without overwriting.
  try {
    linkSync(aside, lockPath);
    unlinkSync(aside);
  } catch (err) {
    if (err.code === "EEXIST") {
      // A third lock appeared in the restore window. Leave the moved file
      // in place as evidence and fail loudly; the displaced holder will
      // fail its next assertHeld() instead of committing blindly.
      throw new FileLockError("LOCK_COMPROMISED",
        `A fresh lock was displaced while removing a stale lock and could not be ` +
        `restored because another lock appeared. The displaced lock file was kept ` +
        `at ${aside} for inspection.`);
    }
    throw err;
  }
  return false;
}

// Try to break a lock that is older than staleMs. Returns true when the way
// is clear to retry acquisition.
function breakIfStale(lockPath, snap, staleMs) {
  if (staleMs === null || !snap || snap.kind !== "file") return false;
  if (Date.now() - snap.stat.mtimeMs <= staleMs) return false;
  return removeIfMatches(lockPath, {
    dev: snap.stat.dev,
    ino: snap.stat.ino,
    token: (snap.record && snap.record.token) || null,
  });
}

function makeHandle(lockPath, token, identity, opts) {
  let released = false;
  let heartbeat = null;

  const handle = {
    path: lockPath,
    // Proof of ownership for this handle. Do not log it.
    ownerToken: token,
    get released() { return released; },

    // True when the lock file on disk is still this handle's lock.
    isHeld() {
      if (released) return false;
      const snap = snapshot(lockPath);
      return Boolean(snap && snap.kind === "file" && snap.record &&
        snap.record.token === token &&
        snap.stat.dev === identity.dev && snap.stat.ino === identity.ino);
    },

    // Fail closed when this handle no longer owns the lock, for example
    // after a stale break. Call immediately before committing work that
    // must happen exactly once.
    assertHeld() {
      if (!handle.isHeld()) {
        throw new FileLockError("LOCK_NOT_HELD",
          `File lock ${lockPath} is no longer held by this process. ` +
          `Refusing to commit work that requires the lock.`);
      }
    },

    // Refresh the lock file timestamp so stale stealing does not break a
    // live holder. Only the owner may touch, and only its own file.
    touch() {
      // Open first and verify the inode before touching, so a lock that
      // was stolen and recreated is never refreshed by its old owner.
      const fd = openSync(lockPath, "r+");
      try {
        const stat = fstatSync(fd);
        if (stat.dev !== identity.dev || stat.ino !== identity.ino) {
          throw new FileLockError("LOCK_NOT_HELD",
            `File lock ${lockPath} is no longer held by this process.`);
        }
        const now = new Date();
        futimesSync(fd, now, now);
      } finally {
        closeSync(fd);
      }
      handle.assertHeld();
    },

    // Release the lock. Only the owner token can release; if the lock on
    // disk belongs to someone else, this throws and deletes nothing.
    release() {
      if (released) return false;
      if (heartbeat) {
        clearInterval(heartbeat);
        heartbeat = null;
      }
      const snap = snapshot(lockPath);
      if (!snap) {
        released = true;
        return false;
      }
      if (snap.kind !== "file" || !snap.record || snap.record.token !== token ||
          snap.stat.dev !== identity.dev || snap.stat.ino !== identity.ino) {
        throw new FileLockError("LOCK_NOT_OWNER",
          `Refusing to release file lock ${lockPath}: it is held by ` +
          `${describeHolder(snap)}, not by this handle. Nothing was deleted.`);
      }
      const removed = removeIfMatches(lockPath, {
        dev: identity.dev, ino: identity.ino, token,
      });
      released = true;
      if (!removed) {
        throw new FileLockError("LOCK_NOT_OWNER",
          `File lock ${lockPath} changed while releasing and was left in place.`);
      }
      return true;
    },
  };

  if (opts.heartbeatMs !== null) {
    heartbeat = setInterval(() => {
      try {
        handle.touch();
      } catch {
        // The lock was lost. Stop heartbeating; assertHeld() will surface
        // the loss to the holder before it commits.
        clearInterval(heartbeat);
        heartbeat = null;
      }
    }, opts.heartbeatMs);
    if (typeof heartbeat.unref === "function") heartbeat.unref();
  }

  return handle;
}

// One acquisition attempt. Returns a handle, or null when the lock is held
// by someone else. Throws on a symlink or non-file at the lock path.
function tryAcquireOnce(lockPath, opts) {
  if (opts.createParent) {
    mkdirSync(path.dirname(lockPath), { recursive: true, mode: 0o700 });
  }
  const token = randomBytes(24).toString("hex");
  let fd;
  try {
    fd = openSync(lockPath, "wx", 0o600);
  } catch (err) {
    if (err.code !== "EEXIST") throw err;
    const snap = snapshot(lockPath);
    if (snap && snap.kind !== "file") {
      throw new FileLockError("LOCK_PATH_NOT_FILE",
        `Refusing to use file lock ${lockPath}: the path is ${describeHolder(snap)}. ` +
        `Remove it manually if it is safe to do so.`);
    }
    if (breakIfStale(lockPath, snap, opts.staleMs)) {
      return tryAcquireOnce(lockPath, opts);
    }
    return null;
  }
  try {
    const record = {
      token,
      pid: process.pid,
      ownerLabel: opts.ownerLabel,
      createdAt: new Date().toISOString(),
    };
    writeSync(fd, `${JSON.stringify(record)}\n`, null, "utf8");
    fsyncSync(fd);
    const stat = fstatSync(fd);
    return makeHandle(lockPath, token, { dev: stat.dev, ino: stat.ino }, opts);
  } catch (err) {
    // Never leave a half-written lock we created behind on failure.
    try { unlinkSync(lockPath); } catch { /* already gone */ }
    throw err;
  } finally {
    closeSync(fd);
  }
}

function timeoutError(lockPath, opts) {
  const snap = snapshot(lockPath);
  return new FileLockError("LOCK_TIMEOUT",
    `Timed out after ${opts.timeoutMs} ms waiting for file lock ${lockPath} ` +
    `(held by ${describeHolder(snap)}).`);
}

// Acquire the lock, waiting up to timeoutMs (default 0: fail immediately
// when held). Options: timeoutMs, staleMs (null = never steal, the
// default), pollMs, heartbeatMs, ownerLabel, createParent.
export async function acquireFileLock(lockPath, options = {}) {
  const resolved = resolveLockPath(lockPath);
  const opts = validateOptions(options);
  const deadline = Date.now() + opts.timeoutMs;
  for (;;) {
    const handle = tryAcquireOnce(resolved, opts);
    if (handle) return handle;
    const remaining = deadline - Date.now();
    if (remaining <= 0) throw timeoutError(resolved, opts);
    await new Promise((resolve) =>
      setTimeout(resolve, Math.min(opts.pollMs, remaining)));
  }
}

// Synchronous acquire for callers that cannot await, such as a synchronous
// approval decision. Waiting uses Atomics.wait, so the process sleeps
// without busy-looping. Keep timeoutMs short: the event loop is blocked.
export function acquireFileLockSync(lockPath, options = {}) {
  const resolved = resolveLockPath(lockPath);
  const opts = validateOptions(options);
  const deadline = Date.now() + opts.timeoutMs;
  const sleeper = new Int32Array(new SharedArrayBuffer(4));
  for (;;) {
    const handle = tryAcquireOnce(resolved, opts);
    if (handle) return handle;
    const remaining = deadline - Date.now();
    if (remaining <= 0) throw timeoutError(resolved, opts);
    Atomics.wait(sleeper, 0, 0, Math.min(opts.pollMs, remaining));
  }
}

// Run fn while holding the lock, releasing afterwards even when fn throws.
// fn receives the handle so it can assertHeld() before committing.
export async function withFileLock(lockPath, options, fn) {
  if (typeof options === "function") {
    fn = options;
    options = {};
  }
  const handle = await acquireFileLock(lockPath, options);
  try {
    return await fn(handle);
  } finally {
    handle.release();
  }
}

// Synchronous variant of withFileLock for synchronous critical sections.
export function withFileLockSync(lockPath, options, fn) {
  if (typeof options === "function") {
    fn = options;
    options = {};
  }
  const handle = acquireFileLockSync(lockPath, options);
  try {
    return fn(handle);
  } finally {
    handle.release();
  }
}

// Inspect the current holder without acquiring. Returns null when unlocked.
// The owner token is never included.
export function inspectFileLock(lockPath) {
  const resolved = resolveLockPath(lockPath);
  if (!existsSync(resolved)) return null;
  const snap = snapshot(resolved);
  if (!snap) return null;
  if (snap.kind !== "file") return { locked: true, kind: snap.kind, pid: null, ageMs: null };
  return {
    locked: true,
    kind: "file",
    pid: snap.record && Number.isInteger(snap.record.pid) ? snap.record.pid : null,
    ownerLabel: (snap.record && snap.record.ownerLabel) || null,
    createdAt: (snap.record && snap.record.createdAt) || null,
    ageMs: Math.max(0, Date.now() - snap.stat.mtimeMs),
  };
}
