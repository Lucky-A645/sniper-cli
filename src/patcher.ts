import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';
import { PathSecurityError, resolveSafePath } from './reader.js';

export { PathSecurityError };

export type PatchErrorCode =
  | 'FILE_EXISTS'
  | 'FILE_NOT_FOUND'
  | 'EMPTY_TARGET'
  | 'TARGET_NOT_FOUND'
  | 'TARGET_AMBIGUOUS'
  | 'PROTECTED_PATH'
  | 'NO_BACKUP';

export class PatchError extends Error {
  readonly code: PatchErrorCode;

  constructor(code: PatchErrorCode, message: string) {
    super(message);
    this.name = 'PatchError';
    this.code = code;
  }
}

export interface UndoEntry {
  id: string;
  relPath: string;
  existed: boolean;
  snapshotFile?: string;
  timestamp: string;
  summary: string;
}

export interface PatchResult {
  path: string;
  relPath: string;
  action: 'created' | 'patched';
  diff: string;
  undoId: string;
}

export interface UndoResult {
  relPath: string;
  restored: 'content' | 'deleted';
  undoId: string;
  remainingBackups: number;
}

const UNDO_DIR = '.sniper-undo';
const SNAPSHOTS_DIR = 'snapshots';
const MANIFEST_FILE = 'manifest.json';
const MAX_LCS_CELLS = 250_000;

const ANSI_RED = '\x1b[31m';
const ANSI_GREEN = '\x1b[32m';
const ANSI_CYAN = '\x1b[36m';
const ANSI_RESET = '\x1b[0m';

interface DiffOp {
  type: 'eq' | 'del' | 'add';
  line: string;
  oldLine: number;
  newLine: number;
}

function splitDiffLines(text: string): string[] {
  if (text.length === 0) return [];
  const lines = text.split(/\r?\n/);
  if (text.endsWith('\n') && lines.length > 0 && lines[lines.length - 1] === '') {
    lines.pop();
  }
  return lines;
}

function computeMiddleOps(a: string[], b: string[], oldStart: number, newStart: number): DiffOp[] {
  const m = a.length;
  const n = b.length;

  if (m * n > MAX_LCS_CELLS) {
    const ops: DiffOp[] = [];
    for (let i = 0; i < m; i++) ops.push({ type: 'del', line: a[i]!, oldLine: oldStart + i, newLine: newStart });
    for (let j = 0; j < n; j++) ops.push({ type: 'add', line: b[j]!, oldLine: oldStart + m, newLine: newStart + j });
    return ops;
  }

  const cols = n + 1;
  const dp = new Uint32Array((m + 1) * cols);

  for (let i = m - 1; i >= 0; i--) {
    for (let j = n - 1; j >= 0; j--) {
      if (a[i] === b[j]) {
        dp[i * cols + j] = dp[(i + 1) * cols + (j + 1)]! + 1;
      } else {
        const down = dp[(i + 1) * cols + j]!;
        const right = dp[i * cols + (j + 1)]!;
        dp[i * cols + j] = down >= right ? down : right;
      }
    }
  }

  const ops: DiffOp[] = [];
  let i = 0;
  let j = 0;
  while (i < m && j < n) {
    if (a[i] === b[j]) {
      ops.push({ type: 'eq', line: a[i]!, oldLine: oldStart + i, newLine: newStart + j });
      i++;
      j++;
    } else if (dp[(i + 1) * cols + j]! >= dp[i * cols + (j + 1)]!) {
      ops.push({ type: 'del', line: a[i]!, oldLine: oldStart + i, newLine: newStart + j });
      i++;
    } else {
      ops.push({ type: 'add', line: b[j]!, oldLine: oldStart + i, newLine: newStart + j });
      j++;
    }
  }
  while (i < m) {
    ops.push({ type: 'del', line: a[i]!, oldLine: oldStart + i, newLine: newStart + j });
    i++;
  }
  while (j < n) {
    ops.push({ type: 'add', line: b[j]!, oldLine: oldStart + i, newLine: newStart + j });
    j++;
  }
  return ops;
}

export function renderDiff(
  before: string,
  after: string,
  relPath: string,
  opts?: { color?: boolean; context?: number },
): string {
  if (before === after) return '';
  const color = opts?.color ?? true;
  const context = Math.max(0, opts?.context ?? 3);
  const a = splitDiffLines(before);
  const b = splitDiffLines(after);

  // Trim shared prefix/suffix first to keep LCS bounded on large files.
  let prefix = 0;
  while (prefix < a.length && prefix < b.length && a[prefix] === b[prefix]) {
    prefix++;
  }
  let suffix = 0;
  while (
    suffix < a.length - prefix &&
    suffix < b.length - prefix &&
    a[a.length - 1 - suffix] === b[b.length - 1 - suffix]
  ) {
    suffix++;
  }

  const ops: DiffOp[] = [];
  for (let k = 0; k < prefix; k++) {
    ops.push({ type: 'eq', line: a[k]!, oldLine: k + 1, newLine: k + 1 });
  }
  ops.push(
    ...computeMiddleOps(
      a.slice(prefix, a.length - suffix),
      b.slice(prefix, b.length - suffix),
      prefix + 1,
      prefix + 1,
    ),
  );
  const sufOldStart = a.length - suffix + 1;
  const sufNewStart = b.length - suffix + 1;
  for (let k = 0; k < suffix; k++) {
    ops.push({ type: 'eq', line: a[a.length - suffix + k]!, oldLine: sufOldStart + k, newLine: sufNewStart + k });
  }

  const changedIdx: number[] = [];
  for (let k = 0; k < ops.length; k++) {
    if (ops[k]!.type !== 'eq') changedIdx.push(k);
  }
  if (changedIdx.length === 0) return '';

  const hunks: Array<[number, number]> = [];
  let hStart = Math.max(0, changedIdx[0]! - context);
  let hEnd = Math.min(ops.length - 1, changedIdx[0]! + context);
  for (let k = 1; k < changedIdx.length; k++) {
    const nextStart = Math.max(0, changedIdx[k]! - context);
    const nextEnd = Math.min(ops.length - 1, changedIdx[k]! + context);
    if (nextStart <= hEnd + 1) {
      hEnd = nextEnd;
    } else {
      hunks.push([hStart, hEnd]);
      hStart = nextStart;
      hEnd = nextEnd;
    }
  }
  hunks.push([hStart, hEnd]);

  const oldHeader = before.length === 0 ? '--- /dev/null' : `--- a/${relPath}`;
  const out: string[] = [oldHeader, `+++ b/${relPath}`];

  for (const [start, end] of hunks) {
    const slice = ops.slice(start, end + 1);
    const first = slice[0]!;
    const oldCount = slice.filter((op) => op.type !== 'add').length;
    const newCount = slice.filter((op) => op.type !== 'del').length;
    const oldStart = oldCount === 0 ? Math.max(0, first.oldLine - 1) : first.oldLine;
    const newStart = newCount === 0 ? Math.max(0, first.newLine - 1) : first.newLine;
    const header = `@@ -${oldStart},${oldCount} +${newStart},${newCount} @@`;
    out.push(color ? `${ANSI_CYAN}${header}${ANSI_RESET}` : header);

    for (const op of slice) {
      if (op.type === 'del') {
        out.push(color ? `${ANSI_RED}-${op.line}${ANSI_RESET}` : `-${op.line}`);
      } else if (op.type === 'add') {
        out.push(color ? `${ANSI_GREEN}+${op.line}${ANSI_RESET}` : `+${op.line}`);
      } else {
        out.push(` ${op.line}`);
      }
    }
  }

  return out.join('\n');
}

function assertNotProtected(rootReal: string, safePath: string): string {
  const relPath = path.relative(rootReal, safePath);
  const norm = relPath.split(path.sep).join('/');
  if (!norm || norm === '.') {
    throw new PatchError('PROTECTED_PATH', 'Editing the project root directory is blocked.');
  }
  const segments = norm.split('/');
  if (segments.some((seg) => seg === UNDO_DIR || seg === '.git')) {
    throw new PatchError('PROTECTED_PATH', `Editing protected path "${norm}" is blocked.`);
  }
  return norm;
}

function undoPaths(rootReal: string): { dir: string; snapshots: string; manifest: string } {
  const dir = path.join(rootReal, UNDO_DIR);
  return { dir, snapshots: path.join(dir, SNAPSHOTS_DIR), manifest: path.join(dir, MANIFEST_FILE) };
}

async function atomicWrite(filePath: string, data: string | Buffer): Promise<void> {
  const dir = path.dirname(filePath);
  await fs.mkdir(dir, { recursive: true });
  const tmp = path.join(dir, `.${path.basename(filePath)}.tmp-${process.pid}-${crypto.randomBytes(4).toString('hex')}`);
  try {
    await fs.writeFile(tmp, data);
    await fs.rename(tmp, filePath);
  } catch (err) {
    await fs.unlink(tmp).catch(() => {});
    throw err;
  }
}

async function readManifest(rootReal: string): Promise<UndoEntry[]> {
  const { manifest } = undoPaths(rootReal);
  try {
    const raw = await fs.readFile(manifest, 'utf8');
    const parsed: unknown = JSON.parse(raw);
    return Array.isArray(parsed) ? (parsed as UndoEntry[]) : [];
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return [];
    throw err;
  }
}

async function writeManifest(rootReal: string, entries: UndoEntry[]): Promise<void> {
  const { manifest } = undoPaths(rootReal);
  await atomicWrite(manifest, JSON.stringify(entries, null, 2));
}

function makeUndoId(): string {
  return `${Date.now()}-${crypto.randomUUID().slice(0, 8)}`;
}

export async function writeNewFile(
  projectRoot: string,
  filePath: string,
  content: string,
  opts?: { color?: boolean },
): Promise<PatchResult> {
  const rootReal = await fs.realpath(path.resolve(projectRoot));
  const safePath = await resolveSafePath(projectRoot, filePath);
  const relPath = assertNotProtected(rootReal, safePath);

  try {
    await fs.lstat(safePath);
    throw new PatchError(
      'FILE_EXISTS',
      'Full-file rewrite blocked on existing file. Use applyPatch() for surgical edits.',
    );
  } catch (err) {
    if (err instanceof PatchError) throw err;
    if ((err as NodeJS.ErrnoException).code !== 'ENOENT') throw err;
  }

  const undoId = makeUndoId();
  const entries = await readManifest(rootReal);
  entries.push({
    id: undoId,
    relPath,
    existed: false,
    timestamp: new Date().toISOString(),
    summary: `created ${relPath}`,
  });
  await writeManifest(rootReal, entries);

  await fs.mkdir(path.dirname(safePath), { recursive: true });
  try {
    await fs.writeFile(safePath, content, { encoding: 'utf8', flag: 'wx' });
  } catch (err) {
    // Roll back manifest record if creation failed (e.g. concurrent EEXIST).
    const current = await readManifest(rootReal);
    await writeManifest(
      rootReal,
      current.filter((e) => e.id !== undoId),
    );
    if ((err as NodeJS.ErrnoException).code === 'EEXIST') {
      throw new PatchError(
        'FILE_EXISTS',
        'Full-file rewrite blocked on existing file. Use applyPatch() for surgical edits.',
      );
    }
    throw err;
  }

  return {
    path: safePath,
    relPath,
    action: 'created',
    diff: renderDiff('', content, relPath, { color: opts?.color }),
    undoId,
  };
}

export async function applyPatch(
  projectRoot: string,
  filePath: string,
  targetSnippet: string,
  replacementSnippet: string,
  opts?: { color?: boolean },
): Promise<PatchResult> {
  const rootReal = await fs.realpath(path.resolve(projectRoot));
  const safePath = await resolveSafePath(projectRoot, filePath);
  const relPath = assertNotProtected(rootReal, safePath);

  if (!targetSnippet) {
    throw new PatchError('EMPTY_TARGET', 'targetSnippet must not be empty.');
  }

  let origBuf: Buffer;
  try {
    origBuf = await fs.readFile(safePath);
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') {
      throw new PatchError('FILE_NOT_FOUND', `File not found: ${relPath}`);
    }
    throw err;
  }

  const before = origBuf.toString('utf8');
  let count = 0;
  let searchFrom = 0;
  let firstIdx = -1;
  while (true) {
    const idx = before.indexOf(targetSnippet, searchFrom);
    if (idx === -1) break;
    if (firstIdx === -1) firstIdx = idx;
    count++;
    searchFrom = idx + targetSnippet.length;
  }

  if (count === 0) {
    throw new PatchError('TARGET_NOT_FOUND', `Target snippet not found in ${relPath}.`);
  }
  if (count > 1) {
    throw new PatchError(
      'TARGET_AMBIGUOUS',
      `Target snippet matched ${count} times in ${relPath}; include more surrounding context.`,
    );
  }

  // Use slice rather than String.replace so `$&` / `$$` sequences stay literal.
  const updated = before.slice(0, firstIdx) + replacementSnippet + before.slice(firstIdx + targetSnippet.length);

  const undoId = makeUndoId();
  const snapshotFile = `${undoId}.bak`;
  const { snapshots } = undoPaths(rootReal);
  await atomicWrite(path.join(snapshots, snapshotFile), origBuf);

  const entries = await readManifest(rootReal);
  entries.push({
    id: undoId,
    relPath,
    existed: true,
    snapshotFile,
    timestamp: new Date().toISOString(),
    summary: `patched ${relPath}`,
  });
  await writeManifest(rootReal, entries);

  await atomicWrite(safePath, updated);

  return {
    path: safePath,
    relPath,
    action: 'patched',
    diff: renderDiff(before, updated, relPath, { color: opts?.color }),
    undoId,
  };
}

export async function undoLast(projectRoot: string): Promise<UndoResult> {
  const rootReal = await fs.realpath(path.resolve(projectRoot));
  const entries = await readManifest(rootReal);
  const entry = entries.pop();
  if (!entry) {
    throw new PatchError('NO_BACKUP', 'No undo backups available.');
  }

  const safePath = await resolveSafePath(projectRoot, entry.relPath);
  assertNotProtected(rootReal, safePath);

  if (entry.existed) {
    if (!entry.snapshotFile || path.basename(entry.snapshotFile) !== entry.snapshotFile) {
      throw new PatchError('NO_BACKUP', `Invalid snapshot reference for undo entry ${entry.id}.`);
    }
    const { snapshots } = undoPaths(rootReal);
    const snapPath = path.join(snapshots, entry.snapshotFile);
    const origBuf = await fs.readFile(snapPath);
    await atomicWrite(safePath, origBuf);
    await writeManifest(rootReal, entries);
    await fs.unlink(snapPath).catch((err) => {
      if ((err as NodeJS.ErrnoException).code !== 'ENOENT') throw err;
    });
    return {
      relPath: entry.relPath,
      restored: 'content',
      undoId: entry.id,
      remainingBackups: entries.length,
    };
  }

  await fs.unlink(safePath).catch((err) => {
    if ((err as NodeJS.ErrnoException).code !== 'ENOENT') throw err;
  });
  await writeManifest(rootReal, entries);
  return {
    relPath: entry.relPath,
    restored: 'deleted',
    undoId: entry.id,
    remainingBackups: entries.length,
  };
}

export async function listUndoHistory(projectRoot: string): Promise<UndoEntry[]> {
  const rootReal = await fs.realpath(path.resolve(projectRoot));
  return readManifest(rootReal);
}

export async function hasBackup(projectRoot: string): Promise<boolean> {
  const entries = await listUndoHistory(projectRoot);
  return entries.length > 0;
}
