/**
 * DISPOSABLE experiment: single synthetic device/root, NOT a BF&E state authority,
 * startup/recovery implementation, migration tool, or replacement for AuditLog.
 * Proves state + terminal-row SQLite transaction atomicity in process-kill tests ONLY.
 * No audit authentication, power-loss proof, retention/rotation, multi-writer policy,
 * real credential delivery, production sizing, or authenticated-chain design.
 * Retry lookup covers only 32 retained IDs in this fixture lineage, until their
 * explicit <=60s deadline. Expired unresolved intents require discarding the fixture.
 * No CLI; callers must own a synthetic temp fixture. Never pass production data.
 */
import { DatabaseSync } from "node:sqlite";
import { randomUUID } from "node:crypto";
import { closeSync, existsSync, fstatSync, lstatSync, mkdirSync, openSync, readdirSync, readSync } from "node:fs";
import { basename, dirname, join, resolve } from "node:path";
import { tmpdir } from "node:os";
import { assertPrivateFiles, ensurePrivateDirectory } from "../server/dist/windows-state-acl.js";

export const LIMITS = Object.freeze({ operations: 32, databaseBytes: 64 * 4096, retryMs: 60_000 });
const SYNTHETIC_HMAC = "synthetic-hmac-device-1"; // A label, not a credential or cryptographic algorithm.
const fail = (code) => { throw new Error(`PROTOTYPE_${code}`); };
const allowedCodes = new Set(["FIXTURE", "EXISTS", "INPUT", "LINEAGE", "EXPIRED", "CONFLICT", "CAPACITY",
  "UNRESOLVED", "PRECONDITION", "RECOVERY_REQUIRED", "STORAGE"]);

function staticFailure(error) {
  const code = error instanceof Error ? error.message.replace(/^PROTOTYPE_/, "") : "";
  fail(allowedCodes.has(code) ? code : "STORAGE");
}

function fixturePath(directory) {
  if (typeof directory !== "string") fail("FIXTURE");
  const fixture = resolve(directory);
  if (dirname(fixture) !== resolve(tmpdir(), "opencode") ||
      !/^bfe-sqlite-prototype-[A-Za-z0-9]+$/.test(basename(fixture))) fail("FIXTURE");
  const entry = lstatSync(fixture);
  if (!entry.isDirectory() || entry.isSymbolicLink() ||
      (process.getuid && entry.uid !== process.getuid())) fail("FIXTURE");
  const privateDir = join(fixture, "private");
  if (process.platform === "win32") ensurePrivateDirectory(privateDir);
  else {
    if (!existsSync(privateDir)) mkdirSync(privateDir, { mode: 0o700 });
    const stat = lstatSync(privateDir);
    if (!stat.isDirectory() || stat.isSymbolicLink() || stat.uid !== process.getuid() ||
        (stat.mode & 0o077)) fail("FIXTURE");
  }
  return join(privateDir, "prototype.sqlite");
}

function privateArtifacts(file) {
  const files = readdirSync(dirname(file)).map((name) => {
    if (!["prototype.sqlite", "prototype.sqlite-journal"].includes(name)) fail("FIXTURE");
    return join(dirname(file), name);
  });
  if (process.platform === "win32") assertPrivateFiles(files);
  else for (const name of files) {
    const stat = lstatSync(name);
    if (!stat.isFile() || stat.isSymbolicLink() || stat.nlink !== 1 || stat.uid !== process.getuid() ||
        (stat.mode & 0o077)) fail("FIXTURE");
  }
}

function existingHeader(file) {
  if (!lstatSync(file).isFile()) fail("STORAGE");
  const fd = openSync(file, "r");
  try {
    const size = fstatSync(fd).size;
    const header = Buffer.alloc(100);
    // SQLite fileformat2.html#the_database_header: BE fields, versions 18/19,
    // user_version 60, application_id 68. Read bytes only: SQLite open can recover/write.
    // This identifies the prototype format, NOT authenticity or hostile replacement safety.
    if (size < 4096 || size > LIMITS.databaseBytes || size % 4096 ||
        readSync(fd, header, 0, 100, 0) !== 100 ||
        !header.subarray(0, 16).equals(Buffer.from("SQLite format 3\0")) ||
        header.readUInt16BE(16) !== 4096 || header[18] !== 1 || header[19] !== 1 ||
        header.readUInt32BE(60) !== 1 || header.readUInt32BE(68) !== 1111901520) fail("STORAGE");
  } finally { closeSync(fd); }
}

function canonicalCommand(op, lineage) {
  if (!op || typeof op !== "object" || Array.isArray(op) ||
      Object.keys(op).some((key) => !["id", "lineage", "expiresAt", "kind", "rootId"].includes(key)) ||
      typeof op.id !== "string" || !/^op-[0-9]{1,6}$/.test(op.id) ||
      !["pending", "approve", "revoke", "root"].includes(op.kind) ||
      !Number.isSafeInteger(op.expiresAt) ||
      (op.kind === "root" ? typeof op.rootId !== "string" || !/^root-[0-9]{1,6}$/.test(op.rootId)
        : op.rootId !== undefined)) fail("INPUT");
  if (op.lineage !== lineage) fail("LINEAGE");
  const now = Date.now();
  if (op.expiresAt <= now) fail("EXPIRED");
  if (op.expiresAt > now + LIMITS.retryMs) fail("INPUT");
  return JSON.stringify({ id: op.id, lineage: op.lineage, expiresAt: op.expiresAt,
    kind: op.kind, ...(op.kind === "root" ? { rootId: op.rootId } : {}) });
}

const stateColumns = ["lineage", "revision", "securityEpoch", "rightsEpoch", "rootId", "rootFloor",
  "pending", "approved", "revoked", "credentialHmac", "issuedSecurityEpoch", "issuedRightsEpoch"];
const initialState = () => ({
  lineage: randomUUID(), revision: 0, securityEpoch: 1, rightsEpoch: 1, rootId: "root-0", rootFloor: 1,
  pending: 0, approved: 0, revoked: 0, credentialHmac: null, issuedSecurityEpoch: null, issuedRightsEpoch: null,
});

class SyntheticStore {
  #db;
  #file;
  #blocked = false;
  #closed = false;

  constructor(file, fresh, seed) {
    this.#file = file;
    try {
      if (!fresh) existingHeader(file);
      privateArtifacts(file);
      this.#db = new DatabaseSync(file);
      if (fresh) this.#db.exec("PRAGMA page_size=4096");
      this.#db.exec("PRAGMA journal_mode=DELETE; PRAGMA synchronous=FULL; PRAGMA max_page_count=64;");
      if (fresh) {
        this.#db.exec(`
          PRAGMA application_id=1111901520;
          PRAGMA user_version=1;
          CREATE TABLE state (
            singleton INTEGER PRIMARY KEY CHECK(singleton=1), lineage TEXT NOT NULL,
            revision INTEGER NOT NULL, securityEpoch INTEGER NOT NULL, rightsEpoch INTEGER NOT NULL,
            rootId TEXT NOT NULL, rootFloor INTEGER NOT NULL,
            pending INTEGER NOT NULL CHECK(pending IN (0,1)),
            approved INTEGER NOT NULL CHECK(approved IN (0,1)),
            revoked INTEGER NOT NULL CHECK(revoked IN (0,1)), credentialHmac TEXT,
            issuedSecurityEpoch INTEGER, issuedRightsEpoch INTEGER
          ) STRICT;
          CREATE TABLE intents (
            id TEXT PRIMARY KEY, command TEXT NOT NULL CHECK(length(command)<=256),
            baseRevision INTEGER NOT NULL
          ) STRICT;
          CREATE TABLE decisions (
            id TEXT PRIMARY KEY REFERENCES intents(id), kind TEXT NOT NULL,
            revision INTEGER NOT NULL UNIQUE, outcome TEXT NOT NULL CHECK(outcome='committed')
          ) STRICT;
        `);
        const state = seed ?? initialState();
        this.#db.prepare(`INSERT INTO state VALUES(1,${stateColumns.map(() => "?").join(",")})`)
          .run(...stateColumns.map((key) => state[key]));
      } else if (this.#db.prepare("PRAGMA application_id").get().application_id !== 1111901520 ||
          this.#db.prepare("PRAGMA user_version").get().user_version !== 1 ||
          this.#db.prepare("PRAGMA integrity_check").get().integrity_check !== "ok") fail("STORAGE");
      const settings = this.settings();
      if (settings.journalMode !== "delete" || settings.synchronous !== 2 ||
          settings.maxPageCount !== 64) fail("STORAGE");
      privateArtifacts(file);
    } catch (error) {
      this.#db?.close();
      staticFailure(error);
    }
  }

  #ready() {
    if (this.#closed || this.#blocked) fail("RECOVERY_REQUIRED");
  }

  inspect() {
    this.#ready();
    try {
      const { singleton: _singleton, ...state } = this.#db.prepare("SELECT * FROM state WHERE singleton=1").get();
      return state;
    } catch {
      this.#blocked = true;
      fail("RECOVERY_REQUIRED");
    }
  }

  settings() {
    this.#ready();
    return {
      journalMode: this.#db.prepare("PRAGMA journal_mode").get().journal_mode,
      synchronous: this.#db.prepare("PRAGMA synchronous").get().synchronous,
      maxPageCount: this.#db.prepare("PRAGMA max_page_count").get().max_page_count,
    };
  }

  decisions() {
    this.#ready();
    return this.#db.prepare("SELECT id,kind,revision,outcome FROM decisions ORDER BY revision")
      .all().map((row) => ({ ...row }));
  }

  storage() {
    this.#ready();
    const journal = `${this.#file}-journal`;
    return {
      operations: this.#db.prepare("SELECT count(*) AS n FROM intents").get().n,
      pendingIntents: this.#db.prepare(
        "SELECT count(*) AS n FROM intents i LEFT JOIN decisions d ON d.id=i.id WHERE d.id IS NULL").get().n,
      databaseBytes: lstatSync(this.#file).size,
      // Observed only: max_page_count bounds DB pages, NOT journal/filesystem/production resource use.
      journalBytes: existsSync(journal) ? lstatSync(journal).size : 0,
    };
  }

  authorize(request) {
    try {
      this.#ready();
      // One SQL snapshot: never authorize using caller caches, JSON exports, or inspect().
      const row = this.#db.prepare(`
        SELECT * FROM state WHERE singleton=1 AND approved=1 AND revoked=0
        AND credentialHmac=? AND securityEpoch=? AND rightsEpoch=? AND rootId=?
        AND issuedSecurityEpoch=securityEpoch AND issuedRightsEpoch=rightsEpoch
        AND rightsEpoch>=rootFloor
        AND NOT EXISTS(SELECT 1 FROM intents i LEFT JOIN decisions d ON d.id=i.id WHERE d.id IS NULL)
      `).get(request.credentialHmac, request.securityEpoch, request.rightsEpoch, request.rootId);
      return !!row;
    } catch {
      this.#blocked = true;
      return false;
    }
  }

  decide(op, { fault = () => {} } = {}) {
    this.#ready();
    const state = this.inspect();
    let canonical;
    try { canonical = canonicalCommand(op, state.lineage); } catch (error) { staticFailure(error); }
    let transaction = false, commitAttempted = false, admitted = false;
    try {
      this.#db.exec("BEGIN IMMEDIATE");
      transaction = true;
      const existing = this.#db.prepare("SELECT * FROM intents WHERE id=?").get(op.id);
      if (existing && existing.command !== canonical) fail("CONFLICT");
      const decision = this.#db.prepare("SELECT id,kind,revision,outcome FROM decisions WHERE id=?").get(op.id);
      if (decision) {
        this.#db.exec("ROLLBACK");
        transaction = false;
        return { ...decision };
      }
      if (this.storage().pendingIntents > (existing ? 1 : 0)) fail("UNRESOLVED");
      if (op.kind === "approve" && state.pending !== 1) fail("PRECONDITION");
      if (existing && existing.baseRevision !== state.revision) fail("UNRESOLVED");
      if (!existing) {
        if (this.storage().operations >= LIMITS.operations) fail("CAPACITY");
        this.#db.prepare("INSERT INTO intents VALUES(?,?,?)").run(op.id, canonical, state.revision);
      }
      privateArtifacts(this.#file);
      commitAttempted = true;
      this.#db.exec("COMMIT"); // Intent is durable separately, before the state/decision transaction.
      transaction = false;
      admitted = true;
      fault("intentCommit");
      commitAttempted = false;
      this.#db.exec("BEGIN IMMEDIATE");
      transaction = true;
      fault("preDecisionUpdate");
      const current = this.inspect();
      if (current.revision !== state.revision) fail("UNRESOLVED");
      const next = { ...current, revision: current.revision + 1 };
      if (op.kind === "pending") next.pending = 1;
      if (op.kind === "approve") Object.assign(next, {
        pending: 0, approved: 1, revoked: 0, credentialHmac: SYNTHETIC_HMAC,
        issuedSecurityEpoch: next.securityEpoch, issuedRightsEpoch: next.rightsEpoch,
      });
      if (op.kind === "root") Object.assign(next, {
        rootId: op.rootId, rootFloor: next.rightsEpoch + 1, rightsEpoch: next.rightsEpoch + 1,
      });
      if (op.kind === "revoke") Object.assign(next, {
        pending: 0, approved: 0, revoked: 1, credentialHmac: null,
        issuedSecurityEpoch: null, issuedRightsEpoch: null, securityEpoch: next.securityEpoch + 1,
      });
      this.#db.prepare(`UPDATE state SET ${stateColumns.map((key) => `${key}=?`).join(",")} WHERE singleton=1`)
        .run(...stateColumns.map((key) => next[key]));
      fault("afterStateUpdate");
      this.#db.prepare("INSERT INTO decisions VALUES(?,?,?,'committed')").run(op.id, op.kind, next.revision);
      privateArtifacts(this.#file);
      fault("preCommit");
      commitAttempted = true;
      this.#db.exec("COMMIT");
      transaction = false;
      fault("postCommitPublication");
      return { id: op.id, kind: op.kind, revision: next.revision, outcome: "committed" };
    } catch (error) {
      // A thrown COMMIT/publication is unknown, not evidence that a rollback happened.
      if (transaction && !commitAttempted) {
        try { this.#db.exec("ROLLBACK"); } catch { this.#blocked = true; }
      }
      if (commitAttempted || admitted || this.#blocked) {
        this.#blocked = true;
        fail("RECOVERY_REQUIRED");
      }
      staticFailure(error);
    }
  }

  close() {
    if (this.#closed) return;
    this.#closed = true;
    try { this.#db.close(); } catch { fail("RECOVERY_REQUIRED"); }
  }
}

function openFixture(directory, fresh, seed) {
  try {
    const file = fixturePath(directory);
    if (fresh) {
      if (existsSync(file)) fail("EXISTS");
      const fd = openSync(file, "wx", 0o600);
      closeSync(fd);
    } else if (!existsSync(file)) fail("FIXTURE");
    return new SyntheticStore(file, fresh, seed);
  } catch (error) { staticFailure(error); }
}

export const createSyntheticStore = (directory) => openFixture(directory, true);
// Explicit test-fixture recovery only; not startup integration or repair of real state.
export const reopenSyntheticStore = (directory) => openFixture(directory, false);

export function sanitizedRestore(source, newDirectory) {
  if (!(source instanceof SyntheticStore) || source.storage().pendingIntents) fail("UNRESOLVED");
  const previous = source.inspect();
  return openFixture(newDirectory, true, {
    ...initialState(), revision: previous.revision + 1, rootId: previous.rootId,
    securityEpoch: previous.securityEpoch + 1, rightsEpoch: Math.max(previous.rightsEpoch, previous.rootFloor) + 1,
    rootFloor: Math.max(previous.rightsEpoch, previous.rootFloor) + 1,
  });
}
