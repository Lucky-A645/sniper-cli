import type { Dirent, Stats } from 'node:fs';
import fs from 'node:fs/promises';
import path from 'node:path';
import { PathSecurityError, resolveSafePath } from './reader.js';
import { getVaultDir, scrubSecrets } from './vault.js';

export interface GlobResult {
  matches: string[];
  truncated: boolean;
  totalScanned: number;
}

export interface GrepMatch {
  file: string;
  line: number;
  text: string;
}

export interface GrepResult {
  matches: GrepMatch[];
  truncated: boolean;
  filesSearched: number;
}

export interface ProjectMemory {
  content: string;
  sources: string[];
  truncated: boolean;
}

export interface CustomCommand {
  name: string;
  description: string;
  template: string;
  source: 'project' | 'global';
  path: string;
}

const IGNORED_DIRS = new Set([
  '.git', 'node_modules', 'dist', '.sniper-undo', 'coverage', '.next', 'build', 'out',
]);
const BINARY_EXTS = new Set([
  '.png', '.jpg', '.jpeg', '.gif', '.webp', '.ico', '.mp4', '.mov', '.mp3', '.wav',
  '.zip', '.tar', '.gz', '.pdf', '.wasm', '.bak', '.sqlite', '.db', '.lock',
]);
const MAX_GREP_FILE_BYTES = 1024 * 1024;
const BINARY_SNIFF_BYTES = 512;
const COMMAND_NAME_RE = /^[a-zA-Z0-9_-]+$/;
const FRONTMATTER_RE = /^---\r?\n([\s\S]*?)\r?\n---(?:\r?\n|$)/;

function isIgnorableFsError(err: unknown): boolean {
  const code = (err as NodeJS.ErrnoException | null)?.code;
  return code === 'ENOENT' || code === 'EACCES' || code === 'EPERM' || code === 'ENOTDIR';
}

function comparePosix(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

function globToRegexSource(pattern: string): string {
  let out = '';
  for (let i = 0; i < pattern.length; i++) {
    const ch = pattern[i]!;
    if (ch === '*') {
      if (pattern[i + 1] === '*') {
        out += pattern[i + 2] === '/' ? '(?:.*/)?' : '.*';
        i += pattern[i + 2] === '/' ? 2 : 1;
      } else {
        out += '[^/]*';
      }
    } else if (ch === '?') {
      out += '[^/]';
    } else if (ch === '{') {
      let depth = 1;
      let j = i + 1;
      let start = j;
      const parts: string[] = [];
      for (; j < pattern.length && depth > 0; j++) {
        if (pattern[j] === '{') depth++;
        else if (pattern[j] === '}') depth--;
        else if (pattern[j] === ',' && depth === 1) {
          parts.push(pattern.slice(start, j));
          start = j + 1;
        }
      }
      if (depth === 0) {
        parts.push(pattern.slice(start, j - 1));
        out += `(?:${parts.map(globToRegexSource).join('|')})`;
        i = j - 1;
      } else {
        out += '\\{';
      }
    } else {
      out += '.+^$()[]|{}\\'.includes(ch) ? `\\${ch}` : ch;
    }
  }
  return out;
}

function compileGlob(rawPattern: string): RegExp {
  const normalized = rawPattern.trim().replace(/\\/g, '/').replace(/^(?:\.\/)+/, '');
  if (!normalized) throw new Error('Glob pattern must not be empty');
  return new RegExp(`^${globToRegexSource(normalized)}$`);
}

interface RepoFileEntry {
  absPath: string;
  relPath: string;
}

async function collectRepoFiles(projectRoot: string): Promise<RepoFileEntry[]> {
  const rootReal = await fs.realpath(path.resolve(projectRoot));
  const files: RepoFileEntry[] = [];
  const visitedDirs = new Set<string>([rootReal]);
  const stack: Array<{ absDir: string; relDir: string }> = [{ absDir: rootReal, relDir: '' }];

  while (stack.length > 0) {
    const current = stack.pop()!;
    let entries: Dirent[];
    try {
      entries = await fs.readdir(current.absDir, { withFileTypes: true });
    } catch (err) {
      if (isIgnorableFsError(err)) continue;
      throw err;
    }

    for (const entry of entries) {
      const name = entry.name;
      const fullPath = path.join(current.absDir, name);
      const relPath = current.relDir ? `${current.relDir}/${name}` : name;

      let isDir = entry.isDirectory();
      let isFile = entry.isFile();
      let targetPath = fullPath;

      if (entry.isSymbolicLink()) {
        try {
          targetPath = await resolveSafePath(rootReal, fullPath);
          const info: Stats = await fs.stat(targetPath);
          isDir = info.isDirectory();
          isFile = info.isFile();
        } catch (err) {
          if (err instanceof PathSecurityError || isIgnorableFsError(err)) continue;
          throw err;
        }
      }

      if (isDir) {
        if (IGNORED_DIRS.has(name)) continue;
        try {
          const safeDir = entry.isSymbolicLink() ? targetPath : await resolveSafePath(rootReal, fullPath);
          if (!visitedDirs.has(safeDir)) {
            visitedDirs.add(safeDir);
            stack.push({ absDir: safeDir, relDir: relPath });
          }
        } catch (err) {
          if (err instanceof PathSecurityError || isIgnorableFsError(err)) continue;
          throw err;
        }
      } else if (isFile && !BINARY_EXTS.has(path.extname(name).toLowerCase())) {
        files.push({ absPath: targetPath, relPath });
      }
    }
  }

  files.sort((a, b) => comparePosix(a.relPath, b.relPath));
  return files;
}

export async function globFiles(
  projectRoot: string,
  pattern: string,
  opts?: { maxResults?: number },
): Promise<GlobResult> {
  const maxResults = Math.max(1, Math.floor(opts?.maxResults ?? 100));
  const regex = compileGlob(pattern);
  const allFiles = await collectRepoFiles(projectRoot);
  const matched = allFiles.map((f) => f.relPath).filter((rel) => regex.test(rel));
  const truncated = matched.length > maxResults;
  return {
    matches: truncated ? matched.slice(0, maxResults) : matched,
    truncated,
    totalScanned: allFiles.length,
  };
}

export async function grepRepo(
  projectRoot: string,
  query: string,
  opts?: {
    glob?: string;
    ignoreCase?: boolean;
    isRegex?: boolean;
    maxMatches?: number;
    maxLineLen?: number;
  },
): Promise<GrepResult> {
  if (!query) throw new Error('Search query must not be empty');
  const maxMatches = Math.max(1, Math.floor(opts?.maxMatches ?? 60));
  const maxLineLen = Math.max(10, Math.floor(opts?.maxLineLen ?? 180));
  const ignoreCase = opts?.ignoreCase ?? false;
  const globRe = opts?.glob ? compileGlob(opts.glob) : null;

  let regex: RegExp | null = null;
  if (opts?.isRegex) {
    try {
      regex = new RegExp(query, ignoreCase ? 'i' : '');
    } catch (err) {
      throw new Error(`Invalid regex pattern: ${err instanceof Error ? err.message : String(err)}`);
    }
  }
  const needle = ignoreCase ? query.toLowerCase() : query;
  const allFiles = await collectRepoFiles(projectRoot);
  const matches: GrepMatch[] = [];
  let filesSearched = 0;
  let truncated = false;

  for (const file of allFiles) {
    if (globRe && !globRe.test(file.relPath)) continue;
    let buf: Buffer;
    try {
      const info = await fs.stat(file.absPath);
      if (!info.isFile() || info.size > MAX_GREP_FILE_BYTES) continue;
      buf = await fs.readFile(file.absPath);
    } catch (err) {
      if (isIgnorableFsError(err)) continue;
      throw err;
    }
    if (buf.subarray(0, BINARY_SNIFF_BYTES).includes(0)) continue;
    filesSearched++;

    const lines = buf.toString('utf8').split(/\r?\n/);
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i]!;
      const hit = regex ? regex.test(line) : (ignoreCase ? line.toLowerCase() : line).includes(needle);
      if (!hit) continue;
      if (matches.length >= maxMatches) {
        truncated = true;
        break;
      }
      const trimmed = line.trim();
      const text = trimmed.length > maxLineLen ? `${trimmed.slice(0, maxLineLen - 3)}...` : trimmed;
      matches.push({ file: file.relPath, line: i + 1, text });
    }
    if (truncated) break;
  }

  return { matches, truncated, filesSearched };
}

async function readContainedFile(
  rootDir: string,
  relPath: string,
): Promise<{ path: string; content: string } | null> {
  try {
    const safePath = await resolveSafePath(rootDir, relPath);
    const info = await fs.stat(safePath);
    if (!info.isFile()) return null;
    return { path: safePath, content: await fs.readFile(safePath, 'utf8') };
  } catch (err) {
    if (err instanceof PathSecurityError || isIgnorableFsError(err)) return null;
    throw err;
  }
}

export async function loadProjectMemory(
  projectRoot: string,
  opts?: { vaultDir?: string; maxChars?: number; extraSecrets?: string[] },
): Promise<ProjectMemory> {
  const maxChars = Math.max(1, Math.floor(opts?.maxChars ?? 4000));
  const sections: string[] = [];
  const sources: string[] = [];

  for (const [root, label] of [
    [getVaultDir(opts?.vaultDir), 'Global SNIPER.md'],
    [projectRoot, 'Project SNIPER.md'],
  ] as const) {
    const loaded = await readContainedFile(root, 'SNIPER.md');
    if (loaded && loaded.content.trim()) {
      sections.push(`[${label}]\n${loaded.content.trim()}`);
      sources.push(loaded.path);
    }
  }

  if (sections.length === 0) return { content: '', sources: [], truncated: false };
  const scrubbed = scrubSecrets(sections.join('\n\n'), opts?.extraSecrets);
  if (scrubbed.length <= maxChars) return { content: scrubbed, sources, truncated: false };

  const suffix = '\n... (truncated)';
  const content =
    maxChars > suffix.length
      ? `${scrubbed.slice(0, maxChars - suffix.length)}${suffix}`
      : scrubbed.slice(0, maxChars);
  return { content, sources, truncated: true };
}

function parseCommandMarkdown(raw: string): { description: string; template: string } {
  let body = raw;
  let description = '';
  const fm = raw.match(FRONTMATTER_RE);
  if (fm) {
    body = raw.slice(fm[0].length);
    const descMatch = fm[1]!.match(/^\s*description\s*:\s*(.+?)\s*$/m);
    if (descMatch) description = descMatch[1]!.replace(/^(['"])(.*)\1$/, '$2').trim();
  }
  const template = body.trim();
  if (!description) {
    const heading = template.match(/^#+\s+(.+?)\s*$/m);
    description = heading
      ? heading[1]!.trim()
      : (template.split(/\r?\n/).find((l) => l.trim().length > 0)?.trim() ?? '');
  }
  if (description.length > 100) description = `${description.slice(0, 97)}...`;
  return { description, template };
}

async function loadCommandsFromDir(
  rootDir: string,
  relDir: string,
  source: 'global' | 'project',
  commands: Map<string, CustomCommand>,
  extraSecrets?: string[],
): Promise<void> {
  let entries: Dirent[];
  try {
    const dirPath = await resolveSafePath(rootDir, relDir);
    entries = await fs.readdir(dirPath, { withFileTypes: true });
  } catch (err) {
    if (err instanceof PathSecurityError || isIgnorableFsError(err)) return;
    throw err;
  }

  entries.sort((a, b) => comparePosix(a.name, b.name));
  for (const entry of entries) {
    if (!entry.name.endsWith('.md')) continue;
    const name = entry.name.slice(0, -3);
    if (!COMMAND_NAME_RE.test(name)) continue;

    const loaded = await readContainedFile(rootDir, path.posix.join(relDir, entry.name));
    if (!loaded) continue;

    const parsed = parseCommandMarkdown(loaded.content);
    commands.set(name, {
      name,
      description: scrubSecrets(parsed.description, extraSecrets),
      template: scrubSecrets(parsed.template, extraSecrets),
      source,
      path: loaded.path,
    });
  }
}

export async function loadCustomCommands(
  projectRoot: string,
  opts?: { vaultDir?: string; extraSecrets?: string[] },
): Promise<Map<string, CustomCommand>> {
  const commands = new Map<string, CustomCommand>();
  await loadCommandsFromDir(getVaultDir(opts?.vaultDir), 'commands', 'global', commands, opts?.extraSecrets);
  await loadCommandsFromDir(projectRoot, '.sniper/commands', 'project', commands, opts?.extraSecrets);
  return commands;
}
