import fs from 'node:fs/promises';
import path from 'node:path';

export class PathSecurityError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'PathSecurityError';
  }
}

export interface SymbolEntry {
  kind: 'class' | 'function' | 'method' | 'interface' | 'type' | 'const' | 'struct' | 'enum' | 'other';
  name: string;
  line: number;
  signature: string;
}

export interface FileOutline {
  path: string;
  totalLines: number;
  sizeBytes: number;
  symbols: SymbolEntry[];
}

export interface RangeResult {
  path: string;
  totalLines: number;
  startLine: number;
  endLine: number;
  truncated: boolean;
  content: string;
}

export interface SmartReadResult {
  path: string;
  mode: 'full' | 'range' | 'outline';
  totalLines: number;
  sizeBytes: number;
  content?: string;
  outline?: FileOutline;
  hint?: string;
}

export interface TrimmedError {
  rootError: string;
  locations: string[];
  snippet: string;
  summary: string;
  originalLineCount: number;
  trimmedLineCount: number;
}

const MAX_SYMLINK_DEPTH = 40;
const MAX_SIG_LEN = 120;

const JS_KEYWORDS = new Set([
  'if', 'for', 'while', 'switch', 'catch', 'function', 'class', 'return', 'new',
  'super', 'import', 'export', 'do', 'else', 'try', 'with', 'typeof', 'delete',
  'await', 'throw', 'case', 'default', 'yield',
]);

function isContained(rootReal: string, target: string): boolean {
  const rel = path.relative(rootReal, target);
  return rel !== '..' && !rel.startsWith(`..${path.sep}`) && !path.isAbsolute(rel);
}

async function resolveWithSymlinks(target: string, depth = 0): Promise<string> {
  if (depth > MAX_SYMLINK_DEPTH) {
    throw new PathSecurityError(`Too many symlink levels while resolving "${target}"`);
  }

  let current = path.resolve(target);
  const pending: string[] = [];

  while (true) {
    try {
      const real = await fs.realpath(current);
      return pending.length > 0 ? path.join(real, ...pending.reverse()) : real;
    } catch (err) {
      const code = (err as NodeJS.ErrnoException).code;
      if (code === 'ELOOP') {
        throw new PathSecurityError(`Symlink loop detected at "${current}"`);
      }
      if (code !== 'ENOENT') {
        throw err;
      }

      // Catch dangling symlinks so a write through one cannot escape root.
      try {
        const lstat = await fs.lstat(current);
        if (lstat.isSymbolicLink()) {
          const linkTarget = await fs.readlink(current);
          const next = path.resolve(path.dirname(current), linkTarget);
          const resolvedLink = await resolveWithSymlinks(next, depth + 1);
          return pending.length > 0 ? path.join(resolvedLink, ...pending.reverse()) : resolvedLink;
        }
      } catch (lerr) {
        if ((lerr as NodeJS.ErrnoException).code !== 'ENOENT') {
          throw lerr;
        }
      }

      const parent = path.dirname(current);
      if (parent === current) {
        return pending.length > 0 ? path.join(current, ...pending.reverse()) : current;
      }
      pending.push(path.basename(current));
      current = parent;
    }
  }
}

export async function resolveSafePath(projectRoot: string, targetPath: string): Promise<string> {
  if (!targetPath || targetPath.trim().length === 0) {
    throw new PathSecurityError('Target path must not be empty');
  }
  if (targetPath.includes('\0') || projectRoot.includes('\0')) {
    throw new PathSecurityError('Null byte in path is not allowed');
  }

  const rootReal = await fs.realpath(path.resolve(projectRoot));
  const candidate = path.resolve(rootReal, targetPath);

  if (!isContained(rootReal, candidate)) {
    throw new PathSecurityError(`Path escapes project root: "${targetPath}"`);
  }

  const resolved = await resolveWithSymlinks(candidate);
  if (!isContained(rootReal, resolved)) {
    throw new PathSecurityError(`Symlink escapes project root: "${targetPath}"`);
  }

  return resolved;
}

function splitLines(text: string): string[] {
  if (text.length === 0) return [];
  const lines = text.split(/\r?\n/);
  if (text.endsWith('\n') && lines.length > 0 && lines[lines.length - 1] === '') {
    lines.pop();
  }
  return lines;
}

function capSig(line: string): string {
  const trimmed = line.trim();
  return trimmed.length > MAX_SIG_LEN ? `${trimmed.slice(0, MAX_SIG_LEN - 3)}...` : trimmed;
}

function detectLang(ext: string): 'ts' | 'py' | 'go' | 'rs' | 'jvm' | 'any' {
  switch (ext) {
    case '.ts':
    case '.tsx':
    case '.mts':
    case '.cts':
    case '.js':
    case '.jsx':
    case '.mjs':
    case '.cjs':
      return 'ts';
    case '.py':
    case '.pyw':
      return 'py';
    case '.go':
      return 'go';
    case '.rs':
      return 'rs';
    case '.java':
    case '.kt':
    case '.kts':
      return 'jvm';
    default:
      return 'any';
  }
}

function matchTsSymbol(trimmed: string, indented: boolean): { kind: SymbolEntry['kind']; name: string } | null {
  let m: RegExpMatchArray | null;
  if ((m = trimmed.match(/^(?:export\s+(?:default\s+)?)?(?:abstract\s+)?class\s+([A-Za-z_$][\w$]*)/))) {
    return { kind: 'class', name: m[1]! };
  }
  if ((m = trimmed.match(/^(?:export\s+)?interface\s+([A-Za-z_$][\w$]*)/))) {
    return { kind: 'interface', name: m[1]! };
  }
  if ((m = trimmed.match(/^(?:export\s+)?type\s+([A-Za-z_$][\w$]*)\s*(?:<[^>]*>)?\s*=/))) {
    return { kind: 'type', name: m[1]! };
  }
  if ((m = trimmed.match(/^(?:export\s+)?(?:const\s+)?enum\s+([A-Za-z_$][\w$]*)/))) {
    return { kind: 'enum', name: m[1]! };
  }
  if ((m = trimmed.match(/^(?:export\s+(?:default\s+)?)?(?:async\s+)?function\s*\*?\s*([A-Za-z_$][\w$]*)/))) {
    return { kind: 'function', name: m[1]! };
  }
  if (
    (m = trimmed.match(
      /^(?:export\s+)?const\s+([A-Za-z_$][\w$]*)\s*(?::[^=]+)?=\s*(?:async\s*)?(?:\([^)]*\)|[A-Za-z_$][\w$]*)\s*(?::[^=]+)?=>/,
    )) ||
    (m = trimmed.match(/^(?:export\s+)?const\s+([A-Za-z_$][\w$]*)\s*(?::[^=]+)?=\s*(?:async\s+)?function\b/))
  ) {
    return { kind: 'const', name: m[1]! };
  }
  const hasMod = /^(?:public|private|protected|static|readonly|override|abstract|async|get|set)\s+/.test(trimmed);
  if (
    (indented || hasMod) &&
    (m = trimmed.match(
      /^(?:(?:public|private|protected|static|readonly|override|abstract|async|get|set)\s+)*([A-Za-z_$][\w$]*)\s*(?:<[^>]*>)?\s*\([^;]*\)\s*(?::[^{;]+)?\{/,
    ))
  ) {
    const name = m[1]!;
    if (!JS_KEYWORDS.has(name)) {
      return { kind: 'method', name };
    }
  }
  return null;
}

function matchPySymbol(trimmed: string, indented: boolean): { kind: SymbolEntry['kind']; name: string } | null {
  let m: RegExpMatchArray | null;
  if ((m = trimmed.match(/^class\s+([A-Za-z_]\w*)/))) {
    return { kind: 'class', name: m[1]! };
  }
  if ((m = trimmed.match(/^(?:async\s+)?def\s+([A-Za-z_]\w*)\s*\(/))) {
    return { kind: indented ? 'method' : 'function', name: m[1]! };
  }
  return null;
}

function matchGoSymbol(trimmed: string): { kind: SymbolEntry['kind']; name: string } | null {
  let m: RegExpMatchArray | null;
  if ((m = trimmed.match(/^func\s+(\([^)]+\)\s*)?([A-Za-z_]\w*)\s*(?:\[[^\]]*\])?\s*\(/))) {
    return { kind: m[1] ? 'method' : 'function', name: m[2]! };
  }
  if ((m = trimmed.match(/^type\s+([A-Za-z_]\w*)\s+struct\b/))) {
    return { kind: 'struct', name: m[1]! };
  }
  if ((m = trimmed.match(/^type\s+([A-Za-z_]\w*)\s+interface\b/))) {
    return { kind: 'interface', name: m[1]! };
  }
  if ((m = trimmed.match(/^type\s+([A-Za-z_]\w*)\s+/))) {
    return { kind: 'type', name: m[1]! };
  }
  return null;
}

function matchRsSymbol(trimmed: string, indented: boolean): { kind: SymbolEntry['kind']; name: string } | null {
  let m: RegExpMatchArray | null;
  if (
    (m = trimmed.match(
      /^(?:pub(?:\([^)]*\))?\s+)?(?:(?:async|unsafe|const)\s+|extern\s+(?:"[^"]*"\s+)?)*fn\s+([A-Za-z_]\w*)/,
    ))
  ) {
    return { kind: indented ? 'method' : 'function', name: m[1]! };
  }
  if ((m = trimmed.match(/^(?:pub(?:\([^)]*\))?\s+)?struct\s+([A-Za-z_]\w*)/))) {
    return { kind: 'struct', name: m[1]! };
  }
  if ((m = trimmed.match(/^(?:pub(?:\([^)]*\))?\s+)?enum\s+([A-Za-z_]\w*)/))) {
    return { kind: 'enum', name: m[1]! };
  }
  if ((m = trimmed.match(/^(?:pub(?:\([^)]*\))?\s+)?(?:unsafe\s+)?trait\s+([A-Za-z_]\w*)/))) {
    return { kind: 'interface', name: m[1]! };
  }
  if ((m = trimmed.match(/^(?:unsafe\s+)?impl(?:<[^>]*>)?\s+([A-Za-z_][\w:<>,\s]*?)(?:\s+for\s+([A-Za-z_][\w:<>,\s]*))?\s*\{/))) {
    const label = m[2] ? `${m[1]!.trim()} for ${m[2].trim()}` : m[1]!.trim();
    return { kind: 'other', name: label };
  }
  if ((m = trimmed.match(/^(?:pub(?:\([^)]*\))?\s+)?type\s+([A-Za-z_]\w*)/))) {
    return { kind: 'type', name: m[1]! };
  }
  return null;
}

function matchJvmSymbol(trimmed: string): { kind: SymbolEntry['kind']; name: string } | null {
  let m: RegExpMatchArray | null;
  if ((m = trimmed.match(/^(?:(?:public|private|protected|internal)\s+)?enum(?:\s+class)?\s+([A-Za-z_]\w*)/))) {
    return { kind: 'enum', name: m[1]! };
  }
  if ((m = trimmed.match(/^(?:(?:public|private|protected|internal|abstract|final|open|sealed|data|static|value)\s+)*class\s+([A-Za-z_]\w*)/))) {
    return { kind: 'class', name: m[1]! };
  }
  if ((m = trimmed.match(/^(?:(?:public|private|protected|internal|sealed|fun)\s+)*interface\s+([A-Za-z_]\w*)/))) {
    return { kind: 'interface', name: m[1]! };
  }
  if (
    (m = trimmed.match(
      /^(?:(?:public|private|protected|internal|override|suspend|inline|operator|infix|open|final|abstract|tailrec|external)\s+)*fun\s+(?:<[^>]*>\s*)?(?:[A-Za-z_][\w<>?,.]*\.)?([A-Za-z_]\w*)\s*\(/,
    ))
  ) {
    return { kind: 'function', name: m[1]! };
  }
  if (
    (m = trimmed.match(
      /^(?:public|private|protected|static|final|abstract|synchronized|native|default)\s+(?:(?:public|private|protected|static|final|abstract|synchronized|native|default)\s+)*(?:<[^>]*>\s+)?[A-Za-z_][\w<>[\].,?\s]*\s+([A-Za-z_]\w*)\s*\([^;]*\)\s*(?:throws\s+[^{;]+)?\{/,
    ))
  ) {
    return { kind: 'method', name: m[1]! };
  }
  return null;
}

function buildOutline(relPath: string, lines: string[], sizeBytes: number, ext: string): FileOutline {
  const lang = detectLang(ext);
  const symbols: SymbolEntry[] = [];

  for (let i = 0; i < lines.length; i++) {
    const raw = lines[i]!;
    const trimmed = raw.trim();
    if (!trimmed) continue;
    if (trimmed.startsWith('//') || trimmed.startsWith('/*') || trimmed.startsWith('*')) continue;
    if ((lang === 'py' || lang === 'any') && trimmed.startsWith('#')) continue;

    const indented = raw.length > raw.trimStart().length;
    let hit: { kind: SymbolEntry['kind']; name: string } | null = null;

    if (lang === 'ts') hit = matchTsSymbol(trimmed, indented);
    else if (lang === 'py') hit = matchPySymbol(trimmed, indented);
    else if (lang === 'go') hit = matchGoSymbol(trimmed);
    else if (lang === 'rs') hit = matchRsSymbol(trimmed, indented);
    else if (lang === 'jvm') hit = matchJvmSymbol(trimmed);
    else {
      hit =
        matchTsSymbol(trimmed, indented) ??
        matchPySymbol(trimmed, indented) ??
        matchGoSymbol(trimmed) ??
        matchRsSymbol(trimmed, indented) ??
        matchJvmSymbol(trimmed);
    }

    if (hit) {
      symbols.push({ kind: hit.kind, name: hit.name, line: i + 1, signature: capSig(trimmed) });
    }
  }

  return { path: relPath, totalLines: lines.length, sizeBytes, symbols };
}

export async function extractOutline(projectRoot: string, targetPath: string): Promise<FileOutline> {
  const rootReal = await fs.realpath(path.resolve(projectRoot));
  const safePath = await resolveSafePath(projectRoot, targetPath);
  const [content, stat] = await Promise.all([fs.readFile(safePath, 'utf8'), fs.stat(safePath)]);
  const relPath = path.relative(rootReal, safePath) || '.';
  return buildOutline(relPath, splitLines(content), stat.size, path.extname(safePath).toLowerCase());
}

export async function readRange(
  projectRoot: string,
  targetPath: string,
  startLine: number,
  endLine: number,
  maxLines = 200,
): Promise<RangeResult> {
  const rootReal = await fs.realpath(path.resolve(projectRoot));
  const safePath = await resolveSafePath(projectRoot, targetPath);
  const content = await fs.readFile(safePath, 'utf8');
  const lines = splitLines(content);
  const relPath = path.relative(rootReal, safePath) || '.';
  const totalLines = lines.length;
  const limit = Math.max(1, Math.floor(maxLines));

  if (totalLines === 0) {
    return { path: relPath, totalLines: 0, startLine: 0, endLine: 0, truncated: false, content: '' };
  }

  const rawStart = Number.isFinite(startLine) ? Math.floor(startLine) : 1;
  const rawEnd = Number.isFinite(endLine) ? Math.floor(endLine) : totalLines;
  const s = Math.max(1, Math.min(rawStart, totalLines));
  const clampedEnd = Math.max(s, Math.min(rawEnd, totalLines));
  const truncated = clampedEnd - s + 1 > limit;
  const e = truncated ? s + limit - 1 : clampedEnd;

  const numbered = lines
    .slice(s - 1, e)
    .map((line, i) => `${s + i}: ${line}`)
    .join('\n');

  return { path: relPath, totalLines, startLine: s, endLine: e, truncated, content: numbered };
}

export async function smartRead(
  projectRoot: string,
  targetPath: string,
  opts?: { startLine?: number; endLine?: number; maxFullLines?: number; maxRangeLines?: number },
): Promise<SmartReadResult> {
  const maxFullLines = opts?.maxFullLines ?? 120;
  const maxRangeLines = opts?.maxRangeLines ?? 200;
  const rootReal = await fs.realpath(path.resolve(projectRoot));
  const safePath = await resolveSafePath(projectRoot, targetPath);
  const [content, stat] = await Promise.all([fs.readFile(safePath, 'utf8'), fs.stat(safePath)]);
  const lines = splitLines(content);
  const relPath = path.relative(rootReal, safePath) || '.';
  const totalLines = lines.length;

  if (opts?.startLine !== undefined || opts?.endLine !== undefined) {
    const limit = Math.max(1, Math.floor(maxRangeLines));
    if (totalLines === 0) {
      return { path: relPath, mode: 'range', totalLines: 0, sizeBytes: stat.size, content: '' };
    }
    const s = Math.max(1, Math.min(Math.floor(opts.startLine ?? 1), totalLines));
    const requestedEnd =
      opts.endLine !== undefined ? Math.floor(opts.endLine) : totalLines;
    const clampedEnd = Math.max(s, Math.min(requestedEnd, totalLines));
    const truncated = clampedEnd - s + 1 > limit;
    const e = truncated ? s + limit - 1 : clampedEnd;
    const numbered = lines
      .slice(s - 1, e)
      .map((line, i) => `${s + i}: ${line}`)
      .join('\n');
    return {
      path: relPath,
      mode: 'range',
      totalLines,
      sizeBytes: stat.size,
      content: numbered,
      ...(truncated
        ? { hint: `Truncated to lines ${s}-${e} of ${totalLines}. Pass startLine=${e + 1} to continue.` }
        : {}),
    };
  }

  if (totalLines <= maxFullLines) {
    const numbered = lines.map((line, i) => `${i + 1}: ${line}`).join('\n');
    return { path: relPath, mode: 'full', totalLines, sizeBytes: stat.size, content: numbered };
  }

  const outline = buildOutline(relPath, lines, stat.size, path.extname(safePath).toLowerCase());
  return {
    path: relPath,
    mode: 'outline',
    totalLines,
    sizeBytes: stat.size,
    outline,
    hint: `File has ${totalLines} lines (> ${maxFullLines}). Returned outline only; request slices with startLine/endLine (max ${maxRangeLines} lines).`,
  };
}

const ANSI_RE = /\x1B\[[0-?]*[ -/]*[@-~]|\x1B\][^\x07]*(?:\x07|\x1B\\)|\x1B[@-Z\\-_]/g;
const NOISE_LINE_RE =
  /^(?:npm (?:notice|warn deprecated)|yarn (?:run|info)|\[\d+\/\d+\]\s+(?:Resolving|Fetching|Linking)|Progress:\s+resolved|\s*[⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏|/\\\-.\u2580-\u259F\s]+$|\s*\[[=>#\-.\s]+\]\s*\d+%)/i;
const ROOT_ERROR_RE =
  /\b(?:TypeError|SyntaxError|ReferenceError|RangeError|URIError|EvalError|AggregateError|AssertionError|Error|Exception|Traceback|ERR!|FAIL(?:ED)?)\b|error\s+TS\d+\b/i;
const FRAME_RE = /^\s*(?:at\s+|File\s+")/;
const INTERNAL_FRAME_RE = /(?:node:internal\/|node:async_hooks|internal\/modules\/|[\\/]node_modules[\\/])/;

function extractLocations(lines: string[]): string[] {
  const seen = new Set<string>();
  const add = (loc: string): void => {
    const cleaned = loc.replace(/^file:\/\//, '');
    if (/^https?:\/\//i.test(cleaned)) return;
    seen.add(cleaned);
  };

  for (const line of lines) {
    for (const m of line.matchAll(/File "([^"]+)", line (\d+)/g)) {
      add(`${m[1]}:${m[2]}`);
    }
    for (const m of line.matchAll(/([A-Za-z]:\\[^\s(:]+\.[A-Za-z0-9]+|(?:\.{0,2}\/)?[A-Za-z0-9_.\-/\\]+\.[A-Za-z0-9]+)\((\d+),(\d+)\)/g)) {
      add(`${m[1]}:${m[2]}:${m[3]}`);
    }
    for (const m of line.matchAll(/(?:^|[\s("'])((?:[A-Za-z]:\\[^\s:)"']+|\.{0,2}\/[^\s:)"']+|[A-Za-z0-9_.\-/\\]+\.[A-Za-z0-9]+)):(\d+)(?::(\d+))?/g)) {
      const file = m[1]!;
      if (file.includes('node_modules')) continue;
      add(m[3] ? `${file}:${m[2]}:${m[3]}` : `${file}:${m[2]}`);
    }
  }
  return [...seen];
}

export function trimErrorLog(rawLog: string, opts?: { maxLines?: number; maxChars?: number }): TrimmedError {
  const maxLines = Math.max(1, opts?.maxLines ?? 30);
  const maxChars = Math.max(50, opts?.maxChars ?? 2500);

  if (!rawLog) {
    return { rootError: '', locations: [], snippet: '', summary: 'Empty log (0 lines)', originalLineCount: 0, trimmedLineCount: 0 };
  }

  const normalized = rawLog.replace(ANSI_RE, '').replace(/\r\n/g, '\n');
  const rawLines = normalized.split('\n').map((line) => {
    if (!line.includes('\r')) return line;
    const parts = line.split('\r').filter((p) => p.length > 0);
    return parts.length > 0 ? parts[parts.length - 1]! : '';
  });
  const originalLineCount = rawLines.length;

  const nonNoise = rawLines.filter((line) => {
    const trimmed = line.trim();
    if (!trimmed) return false;
    return !NOISE_LINE_RE.test(trimmed);
  });

  const hasProjectFrames = nonNoise.some((line) => FRAME_RE.test(line) && !INTERNAL_FRAME_RE.test(line));
  const filtered = hasProjectFrames
    ? nonNoise.filter((line) => !(FRAME_RE.test(line) && INTERNAL_FRAME_RE.test(line)))
    : nonNoise;

  const rootIdx = filtered.findIndex((line) => ROOT_ERROR_RE.test(line));
  const rootError = (rootIdx >= 0 ? filtered[rootIdx] : filtered[0])?.trim() ?? '';

  const locations = extractLocations(filtered);
  if (locations.length === 0) {
    locations.push(...extractLocations(nonNoise));
  }

  const start = rootIdx > 0 ? Math.max(0, rootIdx - 2) : 0;
  let snippetLines = filtered.slice(start, start + maxLines);
  let snippet = snippetLines.join('\n');

  if (snippet.length > maxChars) {
    const suffix = '\n... (truncated)';
    const sliced = snippet.slice(0, Math.max(0, maxChars - suffix.length));
    const lastNl = sliced.lastIndexOf('\n');
    snippet = (lastNl > maxChars / 2 ? sliced.slice(0, lastNl) : sliced) + suffix;
    snippetLines = snippet.split('\n');
  }

  const trimmedLineCount = snippet ? snippetLines.length : 0;
  const locPart = locations.length > 0 ? ` @ ${locations[0]}` : '';
  const summary = `${rootError || 'Error'}${locPart} (${originalLineCount} -> ${trimmedLineCount} lines)`;

  return { rootError, locations, snippet, summary, originalLineCount, trimmedLineCount };
}
