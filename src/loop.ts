import { randomBytes } from 'node:crypto';
import dns from 'node:dns/promises';
import { access, readFile } from 'node:fs/promises';
import { isIP } from 'node:net';
import path from 'node:path';
import { executeGuarded, type FirewallAssessment } from './firewall.js';
import { parseMcpToolName, type McpManager, type McpToolDef } from './mcp.js';
import { applyPatch, writeNewFile } from './patcher.js';
import { smartRead, trimErrorLog } from './reader.js';
import { globFiles, grepRepo, loadProjectMemory } from './search.js';
import type { ChatResponse, ImmortalShield } from './shield.js';
import type { ToolEventKind } from './ui.js';
import {
  saveCheckpoint,
  scrubSecrets,
  type AgentMode,
  type CheckpointState,
  type EffortLevel,
  type TokenUsage,
} from './vault.js';

export type StackKind = 'web' | 'node' | 'python' | 'android' | 'unknown';
export interface StackInfo { kind: StackKind; framework?: string; buildCmd?: string; testCmd?: string; }

export type ParsedAction =
  | { tool: 'read'; path: string; startLine?: number; endLine?: number }
  | { tool: 'patch'; path: string; target: string; replacement: string }
  | { tool: 'write_new'; path: string; content: string }
  | { tool: 'glob'; pattern: string }
  | { tool: 'grep'; query: string; glob?: string; ignoreCase?: boolean }
  | { tool: 'web_fetch'; url: string }
  | { tool: 'subagent'; task: string }
  | { tool: 'mcp'; fullName: string; args: Record<string, unknown> }
  | { tool: 'run'; command: string }
  | { tool: 'done'; summary: string };

export interface RouteDecision { mode: Exclude<AgentMode, 'auto'>; reason: string; }

export interface LoopOptions {
  projectRoot: string;
  task: string;
  mode: Exclude<AgentMode, 'auto'>;
  shield: Pick<ImmortalShield, 'chat' | 'getActiveProviderId'>;
  maxRetries?: number;
  maxSteps?: number;
  confirm?: (assessment: FirewallAssessment) => Promise<boolean>;
  checkpoint?: CheckpointState;
  vaultDir?: string;
  onEvent?: (msg: string) => void;
  onToolEvent?: (kind: ToolEventKind, title: string, detail?: string, ok?: boolean) => void;
  onDiff?: (diff: string) => void;
  color?: boolean;
  planOnly?: boolean;
  mcp?: Pick<McpManager, 'listTools' | 'callTool'>;
  projectMemory?: string;
  extraSecrets?: string[];
  effort?: EffortLevel;
  signal?: AbortSignal;
  onToken?: (chunk: string) => void;
  onThinking?: (chunk: string) => void;
  isSubagent?: boolean;
  fetchImpl?: typeof fetch;
  lookupImpl?: (host: string) => Promise<Array<{ address: string }>>;
}

export interface LoopResult {
  ok: boolean;
  summary: string;
  plan?: string;
  steps: number;
  retriesUsed: number;
  filesChanged: string[];
  testStatus: 'passed' | 'failed' | 'skipped';
  lastError?: string;
  tokensUsed: TokenUsage;
  checkpoint: CheckpointState;
}

const toolDef = (name: string, description: string, properties: Record<string, unknown>, required: string[]) => ({
  type: 'function',
  function: { name, description, parameters: { type: 'object', properties, required } },
});

export const LOOP_TOOLS: unknown[] = [
  toolDef('read', 'Read a file smartly (outline if large, full or line range).', { path: { type: 'string' }, startLine: { type: 'number' }, endLine: { type: 'number' } }, ['path']),
  toolDef('patch', 'Apply an exact surgical replacement inside an existing file.', { path: { type: 'string' }, target: { type: 'string' }, replacement: { type: 'string' } }, ['path', 'target', 'replacement']),
  toolDef('write_new', 'Create a new file that does not already exist.', { path: { type: 'string' }, content: { type: 'string' } }, ['path', 'content']),
  toolDef('glob', 'Find project files matching a glob pattern.', { pattern: { type: 'string' } }, ['pattern']),
  toolDef('grep', 'Search repository files for text or regex matches.', { query: { type: 'string' }, glob: { type: 'string' }, ignoreCase: { type: 'boolean' } }, ['query']),
  toolDef('web_fetch', 'Fetch stripped text from a public http/https URL (SSRF-protected).', { url: { type: 'string' } }, ['url']),
  toolDef('subagent', 'Delegate a focused read-only investigation task to a fresh subagent.', { task: { type: 'string' } }, ['task']),
  toolDef('run', 'Execute a shell command through the safety firewall.', { command: { type: 'string' } }, ['command']),
  toolDef('done', 'Finish the task and trigger self-test verification.', { summary: { type: 'string' } }, ['summary']),
];

const TOOL_ALIASES: Record<string, ParsedAction['tool']> = {
  read: 'read', read_file: 'read',
  patch: 'patch', apply_patch: 'patch',
  write_new: 'write_new', write_new_file: 'write_new',
  glob: 'glob', glob_files: 'glob', find_files: 'glob',
  grep: 'grep', grep_repo: 'grep', search_code: 'grep',
  web_fetch: 'web_fetch', fetch_url: 'web_fetch',
  subagent: 'subagent', delegate: 'subagent',
  mcp: 'mcp',
  run: 'run', run_command: 'run',
  done: 'done', finish: 'done',
};

const PLAN_READONLY_NAMES = new Set(['read', 'glob', 'grep', 'web_fetch', 'subagent', 'done']);
const PLAN_BLOCK_MSG = 'Blocked: /plan mode is read-only. Only read, glob, grep, web_fetch, subagent, trusted MCP, and done are allowed.';
const cleanSeg = (s: string): string => s.replace(/[^A-Za-z0-9_-]/g, '_');
const sanitizeMcpName = (t: McpToolDef): string => `mcp__${cleanSeg(t.server)}__${cleanSeg(t.name)}`;

function resolveMcpFullName(raw: string, mcpNames?: Map<string, string>): string | null {
  const trimmed = raw.trim();
  if (mcpNames?.has(trimmed)) return mcpNames.get(trimmed)!;
  if (parseMcpToolName(trimmed)) return trimmed;
  if (trimmed.startsWith('mcp__')) {
    const rest = trimmed.slice(5);
    const sep = rest.indexOf('__');
    if (sep > 0 && sep + 2 < rest.length) return `mcp:${rest.slice(0, sep)}:${rest.slice(sep + 2)}`;
  }
  return null;
}

const ORCH_STRONG_RE = /\b(?:from scratch|full[- ]?(?:stack|app)|scaffold|greenfield|red[- ]?team|security audit|pen[- ]?test|vulnerabilit(?:y|ies)|owasp|bouncer)\b/;
const ORCH_DOMAIN_RE = /\b(?:auth(?:entication|orization)?|oauth|jwt|rbac|security|audit|payment|stripe|billing|checkout|subscription|deploy(?:ment)?|docker|kubernetes|ci\/cd|terraform)\b/;
const ORCH_BUILD_APP_RE = /\b(?:build|create|architect|design)\s+(?:an?|the)\s+(?:new\s+|full\s+|complete\s+)?(?:app|application|api|backend|frontend|service|platform|dashboard|cli|website|site|server)\b/;
const DB_RE = /\b(?:database|db|postgres(?:ql)?|mysql|sqlite|mongo(?:db)?|prisma|drizzle|schema|migration|firestore|sql)\b/;
const API_RE = /\b(?:api|endpoint|server|backend|rest|graphql|crud|route)s?\b/;
const TRIVIAL_EDIT_RE = /\b(?:typo|spelling|whitespace|comment|docstring|jsdoc|rename|tweak (?:the )?(?:color|text|label|copy|title|spacing|font))\b/;
const EXPLAIN_ONLY_RE = /^(?:explain|describe|summarize|what (?:is|does)|how does|show me)\b/;
const LOOP_RE = /\b(?:fix|bug|broken|crash(?:es|ing)?|fail(?:s|ed|ing)?|error|exception|stack ?trace|regression|tests?|specs?|pytest|vitest|jest|build|compil(?:e|er|ation)|typecheck|tsc|lint|refactor|implement|feature|endpoint|route|handler|api|database|migration|make it pass|update\s+\S+\s+to)\b/;
const BULLET_LINE_RE = /(?:^|\n)\s*(?:[-*]|\d+\.)\s+/g;

export function routeMode(task: string): RouteDecision {
  const text = task.trim();
  const lower = text.toLowerCase();
  const bullets = text.match(BULLET_LINE_RE)?.length ?? 0;

  if (text.length >= 400 || bullets >= 3) return { mode: 'orchestrator', reason: 'long multi-requirement spec' };
  if (ORCH_STRONG_RE.test(lower)) return { mode: 'orchestrator', reason: 'full-app or security workflow' };
  if (ORCH_BUILD_APP_RE.test(lower)) return { mode: 'orchestrator', reason: 'multi-component application build' };
  if (DB_RE.test(lower) && API_RE.test(lower)) return { mode: 'orchestrator', reason: 'database and API architecture' };
  const trivialShort = text.length < 160 && TRIVIAL_EDIT_RE.test(lower);
  if (ORCH_DOMAIN_RE.test(lower) && !trivialShort) {
    return { mode: 'orchestrator', reason: 'auth, security, payments, or deploy task' };
  }
  if (trivialShort && !/\b(?:failing|error|bug|tests?|build)\b/.test(lower)) {
    return { mode: 'fast', reason: 'small single-shot edit' };
  }
  if (EXPLAIN_ONLY_RE.test(lower) && !/\b(?:fix|implement|refactor|build|audit)\b/.test(lower)) {
    return { mode: 'fast', reason: 'read-only explanation' };
  }
  if (LOOP_RE.test(lower)) return { mode: 'loop', reason: 'iterative fix, feature, or verification task' };
  return { mode: 'fast', reason: 'small single-shot task' };
}

const isObj = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);
const isStr = (v: unknown, nonEmpty = false): v is string => typeof v === 'string' && (!nonEmpty || v.trim().length > 0);
const isOptNum = (v: unknown): v is number | undefined => v === undefined || (typeof v === 'number' && Number.isFinite(v));

async function fileExists(p: string): Promise<boolean> {
  try { await access(p); return true; } catch { return false; }
}

export async function detectStack(projectRoot: string): Promise<StackInfo> {
  const pkgPath = path.join(projectRoot, 'package.json');
  if (await fileExists(pkgPath)) {
    try {
      const parsed: unknown = JSON.parse(await readFile(pkgPath, 'utf8'));
      if (isObj(parsed)) {
        const deps: Record<string, unknown> = {
          ...(isObj(parsed.dependencies) ? parsed.dependencies : {}),
          ...(isObj(parsed.devDependencies) ? parsed.devDependencies : {}),
        };
        const scripts = isObj(parsed.scripts) ? parsed.scripts : {};
        const framework = (['next', 'astro', 'svelte', 'vue', 'vite', 'react'] as const).find((fw) =>
          fw === 'svelte' ? 'svelte' in deps || '@sveltejs/kit' in deps : fw in deps,
        );
        const buildCmd = isStr(scripts.build, true) ? 'npm run build' : undefined;
        const testCmd = isStr(scripts.test, true) && !scripts.test.includes('Error: no test specified') ? 'npm test' : undefined;
        return {
          kind: framework ? 'web' : 'node',
          ...(framework ? { framework } : {}),
          ...(buildCmd ? { buildCmd } : {}),
          ...(testCmd ? { testCmd } : {}),
        };
      }
    } catch {
      return { kind: 'node' };
    }
    return { kind: 'node' };
  }

  for (const py of ['pyproject.toml', 'requirements.txt', 'pytest.ini', 'setup.py']) {
    if (await fileExists(path.join(projectRoot, py))) return { kind: 'python', testCmd: 'pytest' };
  }
  const hasWrapper = await fileExists(path.join(projectRoot, 'gradlew'));
  if (hasWrapper || (await fileExists(path.join(projectRoot, 'build.gradle'))) || (await fileExists(path.join(projectRoot, 'build.gradle.kts')))) {
    return { kind: 'android', testCmd: hasWrapper ? './gradlew test' : 'gradle test' };
  }
  return { kind: 'unknown' };
}

function parseJsonObj(raw: string): Record<string, unknown> | null {
  try {
    const v: unknown = JSON.parse(raw);
    return isObj(v) ? v : null;
  } catch {
    return null;
  }
}

function extractMcpArgs(a: Record<string, unknown>, wrapped: boolean): Record<string, unknown> {
  if (isObj(a.args)) return a.args;
  if (isObj(a.arguments)) return a.arguments;
  if (wrapped) return {};
  const { tool: _t, action: _a, type: _ty, ...rest } = a;
  return rest;
}

function validateAction(rawTool: unknown, a: Record<string, unknown>, mcpNames?: Map<string, string>): ParsedAction | null {
  if (!isStr(rawTool, true)) return null;
  const trimmed = rawTool.trim();
  const tool = TOOL_ALIASES[trimmed.toLowerCase()];
  if (!tool) {
    const fullName = resolveMcpFullName(trimmed, mcpNames);
    return fullName ? { tool: 'mcp', fullName, args: extractMcpArgs(a, false) } : null;
  }
  if (tool === 'read') {
    if (!isStr(a.path, true) || !isOptNum(a.startLine) || !isOptNum(a.endLine)) return null;
    return {
      tool, path: a.path,
      ...(a.startLine !== undefined ? { startLine: a.startLine } : {}),
      ...(a.endLine !== undefined ? { endLine: a.endLine } : {}),
    };
  }
  if (tool === 'patch') {
    return isStr(a.path, true) && typeof a.target === 'string' && a.target.length > 0 && typeof a.replacement === 'string'
      ? { tool, path: a.path, target: a.target, replacement: a.replacement }
      : null;
  }
  if (tool === 'write_new') {
    return isStr(a.path, true) && typeof a.content === 'string' ? { tool, path: a.path, content: a.content } : null;
  }
  if (tool === 'glob') return isStr(a.pattern, true) ? { tool, pattern: a.pattern } : null;
  if (tool === 'grep') {
    if (!isStr(a.query, true)) return null;
    if (a.glob !== undefined && typeof a.glob !== 'string') return null;
    if (a.ignoreCase !== undefined && typeof a.ignoreCase !== 'boolean') return null;
    return {
      tool, query: a.query,
      ...(a.glob !== undefined ? { glob: a.glob } : {}),
      ...(a.ignoreCase !== undefined ? { ignoreCase: a.ignoreCase } : {}),
    };
  }
  if (tool === 'web_fetch') return isStr(a.url, true) ? { tool, url: a.url } : null;
  if (tool === 'subagent') return isStr(a.task, true) ? { tool, task: a.task } : null;
  if (tool === 'mcp') {
    const rawName = isStr(a.fullName, true) ? a.fullName : isStr(a.name, true) ? a.name : '';
    const fullName = rawName ? resolveMcpFullName(rawName, mcpNames) : null;
    return fullName ? { tool: 'mcp', fullName, args: extractMcpArgs(a, true) } : null;
  }
  if (tool === 'run') return isStr(a.command, true) ? { tool, command: a.command } : null;
  return typeof a.summary === 'string' ? { tool: 'done', summary: a.summary } : null;
}

interface ParsedActionItem {
  action: ParsedAction;
  toolCallId?: string;
}

function parseActionItems(
  res: Pick<ChatResponse, 'content' | 'toolCalls'>,
  mcpNames?: Map<string, string>,
): ParsedActionItem[] {
  if (Array.isArray(res.toolCalls) && res.toolCalls.length > 0) {
    const items: ParsedActionItem[] = [];
    for (const call of res.toolCalls) {
      if (!isObj(call) || !isObj(call.function)) continue;
      const args = typeof call.function.arguments === 'string'
        ? parseJsonObj(call.function.arguments)
        : isObj(call.function.arguments) ? call.function.arguments : null;
      if (!args) continue;
      const parsed = validateAction(call.function.name, args, mcpNames);
      if (parsed) {
        items.push({
          action: parsed,
          ...(isStr(call.id, true) ? { toolCallId: call.id } : {}),
        });
      }
    }
    if (items.length > 0) return items;
  }

  const content = res.content;
  if (!content) return [];
  const fromObj = (obj: Record<string, unknown> | null) =>
    obj ? validateAction(obj.tool ?? obj.action ?? obj.type, obj, mcpNames) : null;

  const fencedItems: ParsedActionItem[] = [];
  for (const m of content.matchAll(/```(?:json)?\s*([\s\S]*?)```/gi)) {
    const action = fromObj(parseJsonObj((m[1] ?? '').trim()));
    if (action) fencedItems.push({ action });
  }
  if (fencedItems.length > 0) return fencedItems;

  const items: ParsedActionItem[] = [];
  let depth = 0, start = -1, inStr = false, esc = false;
  for (let i = 0; i < content.length; i += 1) {
    const ch = content[i];
    if (depth === 0) {
      if (ch === '{') { start = i; depth = 1; inStr = false; esc = false; }
      continue;
    }
    if (inStr) {
      if (esc) esc = false;
      else if (ch === '\\') esc = true;
      else if (ch === '"') inStr = false;
      continue;
    }
    if (ch === '"') inStr = true;
    else if (ch === '{') depth += 1;
    else if (ch === '}' && --depth === 0 && start >= 0) {
      const action = fromObj(parseJsonObj(content.slice(start, i + 1)));
      if (action) items.push({ action });
      start = -1;
    }
  }
  return items;
}

export function parseActionsFromResponse(
  res: Pick<ChatResponse, 'content' | 'toolCalls'>,
  mcpNames?: Map<string, string>,
): ParsedAction[] {
  return parseActionItems(res, mcpNames).map((item) => item.action);
}

export function parseActionFromResponse(
  res: Pick<ChatResponse, 'content' | 'toolCalls'>,
  mcpNames?: Map<string, string>,
): ParsedAction | null {
  return parseActionsFromResponse(res, mcpNames)[0] ?? null;
}

function isBlockedIpv4(ip: string): boolean {
  const parts = ip.split('.');
  if (parts.length !== 4) return true;
  const octets = parts.map((p) => Number.parseInt(p, 10));
  if (octets.some((o) => !Number.isInteger(o) || o < 0 || o > 255)) return true;
  const a = octets[0]!;
  const b = octets[1]!;
  return (
    a === 0 ||
    a === 10 ||
    a === 127 ||
    (a === 100 && b >= 64 && b <= 127) ||
    (a === 169 && b === 254) ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 168) ||
    a >= 224
  );
}

function expandIpv6(ip: string): number[] | null {
  let clean = ip.toLowerCase().split('%')[0] ?? '';
  const lastColon = clean.lastIndexOf(':');
  const tail = lastColon >= 0 ? clean.slice(lastColon + 1) : '';
  if (tail.includes('.')) {
    const octets = tail.split('.').map((p) => Number.parseInt(p, 10));
    if (octets.length !== 4 || octets.some((o) => !Number.isInteger(o) || o < 0 || o > 255)) return null;
    const hi = ((octets[0]! << 8) | octets[1]!).toString(16);
    const lo = ((octets[2]! << 8) | octets[3]!).toString(16);
    clean = `${clean.slice(0, lastColon + 1)}${hi}:${lo}`;
  }
  const halves = clean.split('::');
  if (halves.length > 2) return null;
  const left = halves[0] ? halves[0].split(':') : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(':') : [];
  const missing = halves.length === 2 ? 8 - left.length - right.length : 0;
  if (missing < 0 || (halves.length === 1 && left.length !== 8)) return null;
  const parts = [...left, ...Array<string>(missing).fill('0'), ...right];
  if (parts.length !== 8) return null;
  const words = parts.map((p) => Number.parseInt(p, 16));
  return words.some((w) => !Number.isInteger(w) || w < 0 || w > 0xffff) ? null : words;
}

function isBlockedIp(ip: string): boolean {
  const clean = ip.trim().toLowerCase().replace(/^\[|\]$/g, '').split('%')[0] ?? '';
  const family = isIP(clean);
  if (family === 4) return isBlockedIpv4(clean);
  if (family !== 6) return true;
  const w = expandIpv6(clean);
  if (!w) return true;
  const allZeroPrefix = w[0] === 0 && w[1] === 0 && w[2] === 0 && w[3] === 0 && w[4] === 0;
  if (allZeroPrefix && w[5] === 0 && (w[6] === 0) && (w[7] === 0 || w[7] === 1)) return true;
  if (allZeroPrefix && (w[5] === 0xffff || w[5] === 0)) {
    const hi = w[6]!;
    const lo = w[7]!;
    return isBlockedIpv4(`${hi >> 8}.${hi & 0xff}.${lo >> 8}.${lo & 0xff}`);
  }
  if ((w[0]! & 0xfe00) === 0xfc00) return true;
  if ((w[0]! & 0xffc0) === 0xfe80) return true;
  return false;
}

export function validateFetchUrl(rawUrl: string): URL {
  const trimmed = rawUrl.trim();
  if (!trimmed) throw new Error('Invalid fetch URL: empty URL');
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Error(`Invalid fetch URL: ${trimmed}`);
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error(`Blocked URL protocol "${parsed.protocol}": only http: and https: are allowed`);
  }
  const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
  if (!host) throw new Error('Invalid fetch URL: missing hostname');
  if (host === 'localhost' || host.endsWith('.localhost')) {
    throw new Error(`Blocked loopback host: ${host}`);
  }
  if (isIP(host) && isBlockedIp(host)) {
    throw new Error(`Blocked private or loopback IP address: ${host}`);
  }
  return parsed;
}

function stripHtmlText(raw: string): string {
  return raw
    .replace(/<!--[\s\S]*?-->/g, ' ')
    .replace(/<script\b[^>]*>[\s\S]*?<\/script>/gi, ' ')
    .replace(/<style\b[^>]*>[\s\S]*?<\/style>/gi, ' ')
    .replace(/<[^>]+>/g, ' ')
    .replace(/&lt;/gi, '<')
    .replace(/&gt;/gi, '>')
    .replace(/&quot;/gi, '"')
    .replace(/&#39;/gi, "'")
    .replace(/&nbsp;/gi, ' ')
    .replace(/&amp;/gi, '&')
    .replace(/\s+/g, ' ')
    .trim();
}

function buildFetchSignal(userSignal: AbortSignal | undefined, timeoutMs: number): { signal: AbortSignal; cleanup: () => void } {
  if (!userSignal) return { signal: AbortSignal.timeout(timeoutMs), cleanup: () => undefined };
  if (typeof AbortSignal.any === 'function') {
    return { signal: AbortSignal.any([userSignal, AbortSignal.timeout(timeoutMs)]), cleanup: () => undefined };
  }
  const ctrl = new AbortController();
  const onAbort = (): void => ctrl.abort(userSignal.reason);
  if (userSignal.aborted) {
    onAbort();
    return { signal: ctrl.signal, cleanup: () => undefined };
  }
  userSignal.addEventListener('abort', onAbort, { once: true });
  const timer = setTimeout(() => ctrl.abort(new Error(`Fetch timed out after ${timeoutMs}ms`)), timeoutMs);
  return { signal: ctrl.signal, cleanup: () => { clearTimeout(timer); userSignal.removeEventListener('abort', onAbort); } };
}

export async function safeWebFetch(
  rawUrl: string,
  opts?: {
    fetchImpl?: typeof fetch;
    lookupImpl?: (host: string) => Promise<Array<{ address: string }>>;
    maxChars?: number;
    timeoutMs?: number;
    extraSecrets?: string[];
    signal?: AbortSignal;
  },
): Promise<{ url: string; text: string; truncated: boolean }> {
  const fetchImpl = opts?.fetchImpl ?? fetch;
  const lookupImpl = opts?.lookupImpl ?? ((host: string) => dns.lookup(host, { all: true }));
  const maxChars = Math.max(1, opts?.maxChars ?? 6000);
  const timeoutMs = opts?.timeoutMs ?? 15_000;
  let current = rawUrl;

  for (let hop = 0; hop <= 5; hop += 1) {
    if (opts?.signal?.aborted) {
      const err = new Error('Request aborted');
      err.name = 'AbortError';
      throw err;
    }
    const url = validateFetchUrl(current);
    const host = url.hostname.toLowerCase().replace(/^\[|\]$/g, '');
    if (!isIP(host)) {
      const addrs = await lookupImpl(host);
      if (addrs.length === 0) throw new Error(`DNS lookup returned no addresses for ${host}`);
      for (const entry of addrs) {
        if (isBlockedIp(entry.address)) {
          throw new Error(`Blocked private or loopback IP resolved for ${host}`);
        }
      }
    }

    const sig = buildFetchSignal(opts?.signal, timeoutMs);
    let res: Response;
    try {
      res = await fetchImpl(url.toString(), {
        method: 'GET',
        redirect: 'manual',
        signal: sig.signal,
        headers: {
          'User-Agent': 'sniper-cli/0.3.0',
          Accept: 'text/html,text/plain,application/json;q=0.9,*/*;q=0.5',
        },
      });
    } finally {
      sig.cleanup();
    }

    if (res.status >= 300 && res.status < 400) {
      const location = res.headers.get('location');
      if (!location) throw new Error(`Redirect (HTTP ${res.status}) missing Location header`);
      if (hop >= 5) throw new Error('Too many redirects (max 5)');
      current = new URL(location, url).toString();
      continue;
    }

    if (!res.ok) throw new Error(`HTTP ${res.status} fetching ${url.origin}${url.pathname}`);
    const body = await res.text();
    const ct = (res.headers.get('content-type') ?? '').toLowerCase();
    const stripped = ct.includes('html') || /^\s*(?:<!doctype\s+html|<html\b)/i.test(body)
      ? stripHtmlText(body)
      : body.replace(/\s+/g, ' ').trim();
    const scrubbed = scrubSecrets(stripped, opts?.extraSecrets);
    const truncated = scrubbed.length > maxChars;
    return {
      url: url.toString(),
      text: truncated ? scrubbed.slice(0, maxChars) : scrubbed,
      truncated,
    };
  }
  throw new Error('Too many redirects (max 5)');
}

function buildSystemPrompt(
  mode: Exclude<AgentMode, 'auto'>,
  stack: StackInfo,
  extra?: { planOnly?: boolean; isSubagent?: boolean; memory?: string; mcpTools?: McpToolDef[] },
): string {
  const stackDesc = [stack.kind, stack.framework && `(${stack.framework})`, stack.buildCmd && `build="${stack.buildCmd}"`, stack.testCmd && `test="${stack.testCmd}"`]
    .filter(Boolean).join(' ');
  const subHint = extra?.isSubagent ? '' : ', subagent({task})';
  const lines = [
    `You are sniper-cli in ${extra?.planOnly ? 'read-only /plan' : mode} mode. Stack: ${stackDesc}.`,
    extra?.planOnly
      ? 'Inspect with read, glob, grep, web_fetch (and trusted MCP tools), then call done({summary}) with a crisp step-by-step plan and target files. Do NOT edit files or run commands.'
      : 'Batch independent read-only tool calls in parallel when useful. Always patch existing files (never full rewrites); use write_new only for brand-new files. Read minimal ranges first.',
    extra?.planOnly
      ? `Tools: read({path,startLine?,endLine?}), glob({pattern}), grep({query,glob?,ignoreCase?}), web_fetch({url})${subHint}, done({summary}).`
      : `Tools: read({path,startLine?,endLine?}), patch({path,target,replacement}), write_new({path,content}), glob({pattern}), grep({query,glob?,ignoreCase?}), web_fetch({url})${subHint}, run({command}), done({summary}).`,
  ];
  const mcpList = (extra?.mcpTools ?? []).filter((t) => !extra?.planOnly || t.trusted).slice(0, 20);
  if (mcpList.length > 0) {
    lines.push('MCP tools (call via {"tool":"<fullName>","args":{...}}):');
    for (const t of mcpList) {
      lines.push(`- ${t.fullName} (${t.trusted ? 'trusted' : 'confirm'}): ${t.description.slice(0, 120)}`);
    }
  }
  lines.push('If native tools are unavailable, reply with one JSON object: {"tool":"...","...":"..."}');
  if (extra?.memory?.trim()) lines.push('', `Project memory:\n${extra.memory.trim()}`);
  return lines.join('\n');
}

const isToolUnsupported = (err: unknown): boolean => {
  const msg = err instanceof Error ? err.message : String(err);
  return /\b400\b/.test(msg) && /\b(?:tool|function|schema|unsupported)\b/i.test(msg);
};

const clipOutput = (text: string): string =>
  text.length <= 2000 ? text : `${text.slice(0, 2000)}\n... (truncated)`;

const firstToolCallId = (res: Pick<ChatResponse, 'toolCalls'>): string | undefined => {
  const first = Array.isArray(res.toolCalls) ? res.toolCalls[0] : undefined;
  return isObj(first) && isStr(first.id, true) ? first.id : undefined;
};

const isAbort = (err: unknown, signal?: AbortSignal): boolean =>
  Boolean(signal?.aborted) || (err instanceof Error && err.name === 'AbortError');

const isReadOnlyAction = (a: ParsedAction): boolean =>
  a.tool === 'read' || a.tool === 'glob' || a.tool === 'grep' || a.tool === 'web_fetch' || a.tool === 'subagent';

export async function runAgentLoop(opts: LoopOptions): Promise<LoopResult> {
  const maxRetries = Math.max(0, opts.maxRetries ?? 3);
  const maxSteps = Math.max(1, opts.maxSteps ?? 12);
  const stack = await detectStack(opts.projectRoot);
  const memory = opts.projectMemory !== undefined
    ? opts.projectMemory
    : (await loadProjectMemory(opts.projectRoot, { vaultDir: opts.vaultDir, extraSecrets: opts.extraSecrets })).content;
  const mcpTools = opts.mcp ? await opts.mcp.listTools() : [];
  const mcpByFull = new Map<string, McpToolDef>();
  const mcpNames = new Map<string, string>();
  const activeTools: unknown[] = LOOP_TOOLS.filter((d) => {
    if (!isObj(d) || !isObj(d.function) || !isStr(d.function.name)) return false;
    if (opts.isSubagent && d.function.name === 'subagent') return false;
    return !opts.planOnly || PLAN_READONLY_NAMES.has(d.function.name);
  });
  for (const t of mcpTools) {
    mcpByFull.set(t.fullName, t);
    const nativeName = sanitizeMcpName(t);
    mcpNames.set(nativeName, t.fullName);
    mcpNames.set(t.fullName, t.fullName);
    if (!opts.planOnly || t.trusted) {
      activeTools.push({
        type: 'function',
        function: {
          name: nativeName,
          description: t.description,
          parameters: isObj(t.inputSchema) ? t.inputSchema : { type: 'object', properties: {} },
        },
      });
    }
  }
  const systemPrompt = buildSystemPrompt(opts.mode, stack, {
    planOnly: opts.planOnly,
    isSubagent: opts.isSubagent,
    memory,
    mcpTools,
  });
  const initialMsgs = [{ role: 'system' as const, content: systemPrompt }, { role: 'user' as const, content: opts.task }];

  const checkpoint: CheckpointState = opts.checkpoint
    ? {
        ...opts.checkpoint,
        mode: opts.mode,
        status: 'running',
        messages: opts.checkpoint.messages.length > 0 ? [...opts.checkpoint.messages] : initialMsgs,
        completedFiles: [...opts.checkpoint.completedFiles],
        tokensUsed: { ...opts.checkpoint.tokensUsed },
        updatedAt: new Date().toISOString(),
      }
    : {
        id: randomBytes(6).toString('hex'),
        projectRoot: path.resolve(opts.projectRoot),
        mode: opts.mode,
        task: opts.task,
        step: 0,
        messages: initialMsgs,
        completedFiles: [],
        tokensUsed: { prompt: 0, completion: 0, total: 0 },
        updatedAt: new Date().toISOString(),
        status: 'running',
      };

  const filesChanged = new Set<string>(checkpoint.completedFiles);
  let toolsSupported = true;
  let retriesUsed = 0;
  let lastError: string | undefined;

  const persist = async (status?: CheckpointState['status']): Promise<void> => {
    if (status) checkpoint.status = status;
    checkpoint.completedFiles = [...filesChanged];
    checkpoint.updatedAt = new Date().toISOString();
    if (!opts.isSubagent) await saveCheckpoint(checkpoint, opts.vaultDir);
  };

  const finish = async (ok: boolean, summary: string, testStatus: LoopResult['testStatus']): Promise<LoopResult> => {
    await persist(ok ? 'completed' : 'failed');
    return {
      ok, summary, steps: checkpoint.step, retriesUsed, filesChanged: [...filesChanged], testStatus,
      ...(!ok && lastError ? { lastError } : {}), tokensUsed: checkpoint.tokensUsed, checkpoint,
    };
  };

  const pushFeedback = (content: string, toolCallId?: string, toolName?: string): void => {
    checkpoint.messages.push(
      toolCallId
        ? { role: 'tool', tool_call_id: toolCallId, ...(toolName ? { name: toolName } : {}), content }
        : { role: 'user', content },
    );
  };

  const emitTool = (kind: ToolEventKind, title: string, detail?: string, ok?: boolean): void => {
    opts.onToolEvent?.(kind, title, detail, ok);
  };

  const chatExtras = {
    ...(opts.vaultDir !== undefined ? { vaultDir: opts.vaultDir } : {}),
    ...(opts.effort !== undefined ? { effort: opts.effort } : {}),
    ...(opts.signal !== undefined ? { signal: opts.signal } : {}),
    ...(opts.onToken !== undefined ? { onToken: opts.onToken } : {}),
    ...(opts.onThinking !== undefined ? { onThinking: opts.onThinking } : {}),
    ...(!opts.isSubagent ? { checkpoint } : {}),
  };

  const executeSingleAction = async (
    action: ParsedAction,
    preConfirmedFetch?: boolean,
  ): Promise<{ feedback: string; toolName: string; aborted?: boolean }> => {
    const toolName = action.tool === 'mcp' ? action.fullName : action.tool;
    if (opts.isSubagent && action.tool === 'subagent') {
      emitTool('warn', 'Blocked (subagent)', 'recursive subagent call', false);
      return { feedback: 'Blocked: subagent recursion is not allowed.', toolName };
    }
    if (
      opts.planOnly &&
      (action.tool === 'patch' || action.tool === 'write_new' || action.tool === 'run' || (action.tool === 'mcp' && !mcpByFull.get(action.fullName)?.trusted))
    ) {
      emitTool('warn', 'Blocked (/plan)', toolName, false);
      return { feedback: PLAN_BLOCK_MSG, toolName };
    }

    try {
      if (action.tool === 'read') {
        const result = await smartRead(opts.projectRoot, action.path, {
          ...(action.startLine !== undefined ? { startLine: action.startLine } : {}),
          ...(action.endLine !== undefined ? { endLine: action.endLine } : {}),
        });
        emitTool('read', action.path, action.startLine !== undefined ? `L${action.startLine}-${action.endLine ?? ''}` : undefined, true);
        return { feedback: JSON.stringify(result), toolName: 'read' };
      }
      if (action.tool === 'glob') {
        const result = await globFiles(opts.projectRoot, action.pattern);
        emitTool('glob', action.pattern, `${result.matches.length} file(s)`, true);
        return { feedback: JSON.stringify(result), toolName: 'glob' };
      }
      if (action.tool === 'grep') {
        const result = await grepRepo(opts.projectRoot, action.query, {
          ...(action.glob !== undefined ? { glob: action.glob } : {}),
          ...(action.ignoreCase !== undefined ? { ignoreCase: action.ignoreCase } : {}),
        });
        emitTool('grep', action.query, `${result.matches.length} match(es)`, true);
        return { feedback: JSON.stringify(result), toolName: 'grep' };
      }
      if (action.tool === 'web_fetch') {
        if (preConfirmedFetch === false) {
          emitTool('warn', 'Fetch denied', action.url, false);
          return { feedback: 'Fetch denied by firewall confirmation.', toolName: 'web_fetch' };
        }
        if (preConfirmedFetch === undefined && opts.confirm) {
          const allowed = await opts.confirm({
            command: `web_fetch ${action.url}`,
            verdict: 'confirm',
            risk: 'medium',
            reasons: ['Outbound HTTP fetch'],
          });
          if (!allowed) {
            emitTool('warn', 'Fetch denied', action.url, false);
            return { feedback: 'Fetch denied by firewall confirmation.', toolName: 'web_fetch' };
          }
        }
        const fetched = await safeWebFetch(action.url, {
          fetchImpl: opts.fetchImpl,
          lookupImpl: opts.lookupImpl,
          extraSecrets: opts.extraSecrets,
          signal: opts.signal,
        });
        emitTool('read', action.url, `${fetched.text.length} chars${fetched.truncated ? ' (trunc)' : ''}`, true);
        return { feedback: JSON.stringify(fetched), toolName: 'web_fetch' };
      }
      if (action.tool === 'subagent') {
        emitTool('stage', 'Subagent', action.task.slice(0, 80));
        const child = await runAgentLoop({
          projectRoot: opts.projectRoot,
          task: action.task,
          mode: 'loop',
          shield: opts.shield,
          maxSteps: 5,
          planOnly: true,
          isSubagent: true,
          vaultDir: opts.vaultDir,
          projectMemory: memory,
          mcp: opts.mcp,
          extraSecrets: opts.extraSecrets,
          confirm: opts.confirm,
          effort: opts.effort,
          signal: opts.signal,
          fetchImpl: opts.fetchImpl,
          lookupImpl: opts.lookupImpl,
        });
        checkpoint.tokensUsed = {
          prompt: checkpoint.tokensUsed.prompt + child.tokensUsed.prompt,
          completion: checkpoint.tokensUsed.completion + child.tokensUsed.completion,
          total: checkpoint.tokensUsed.total + child.tokensUsed.total,
        };
        if (opts.signal?.aborted) return { feedback: 'Cancelled.', toolName: 'subagent', aborted: true };
        const summary = clipOutput(child.ok ? child.summary : `Subagent failed: ${child.summary}`);
        emitTool('done', 'Subagent done', `${child.steps} step(s)`, child.ok);
        return { feedback: summary, toolName: 'subagent' };
      }
      if (action.tool === 'mcp') {
        if (!opts.mcp) {
          emitTool('error', action.fullName, 'MCP not configured', false);
          return { feedback: 'MCP manager is not configured.', toolName: action.fullName };
        }
        const result = await opts.mcp.callTool(action.fullName, action.args, { confirm: opts.confirm });
        const safe = result.content.length > 4000 ? { ...result, content: `${result.content.slice(0, 4000)}\n... (truncated)` } : result;
        emitTool('mcp', action.fullName, result.ok ? 'ok' : (result.error ?? (result.deniedByUser ? 'denied' : 'failed')), result.ok);
        return { feedback: JSON.stringify(safe), toolName: action.fullName };
      }
      if (action.tool === 'patch') {
        const result = await applyPatch(opts.projectRoot, action.path, action.target, action.replacement, { color: opts.color });
        filesChanged.add(result.relPath);
        emitTool('patch', result.relPath, undefined, true);
        opts.onDiff?.(result.diff);
        return { feedback: `Patched ${result.relPath}`, toolName: 'patch' };
      }
      if (action.tool === 'write_new') {
        const result = await writeNewFile(opts.projectRoot, action.path, action.content, { color: opts.color });
        filesChanged.add(result.relPath);
        emitTool('write_new', result.relPath, undefined, true);
        opts.onDiff?.(result.diff);
        return { feedback: `Created ${result.relPath}`, toolName: 'write_new' };
      }
      if (action.tool === 'run') {
        const exec = await executeGuarded(action.command, { cwd: opts.projectRoot, confirm: opts.confirm });
        const runOk = !exec.blocked && !exec.deniedByUser && !exec.timedOut && exec.exitCode === 0;
        const runDetail = exec.blocked ? 'blocked' : exec.deniedByUser ? 'denied' : exec.timedOut ? 'timeout' : runOk ? 'ok' : `exit ${exec.exitCode}`;
        emitTool('run', action.command, runDetail, runOk);
        if (exec.blocked || exec.deniedByUser) {
          return { feedback: exec.stderr || 'Command blocked by firewall.', toolName: 'run' };
        }
        if (exec.timedOut || exec.exitCode !== 0) {
          const trimmed = trimErrorLog([exec.stderr, exec.stdout].filter(Boolean).join('\n'));
          return { feedback: `${exec.timedOut ? 'Timed out' : `Exit code ${exec.exitCode}`}:\n${trimmed.summary}\n${trimmed.snippet}`, toolName: 'run' };
        }
        const out = [exec.stdout, exec.stderr].filter(Boolean).join('\n').trim();
        return { feedback: out ? `OK\n${clipOutput(out)}` : 'OK', toolName: 'run' };
      }
      return { feedback: '', toolName };
    } catch (err) {
      if (isAbort(err, opts.signal)) return { feedback: 'Cancelled.', toolName, aborted: true };
      const msg = err instanceof Error ? err.message : String(err);
      emitTool('error', toolName, msg, false);
      return { feedback: `Tool error (${toolName}): ${msg}`, toolName };
    }
  };

  while (checkpoint.step < maxSteps) {
    if (opts.signal?.aborted) return finish(false, 'Cancelled.', 'skipped');
    checkpoint.step += 1;
    opts.onEvent?.(`Step ${checkpoint.step}/${maxSteps} (${opts.mode})`);
    const prevTotal = checkpoint.tokensUsed.total;
    let res: ChatResponse;
    try {
      res = await opts.shield.chat({
        messages: checkpoint.messages,
        ...(toolsSupported ? { tools: activeTools } : {}),
        ...chatExtras,
      });
    } catch (err) {
      if (isAbort(err, opts.signal)) return finish(false, 'Cancelled.', 'skipped');
      if (toolsSupported && isToolUnsupported(err)) {
        toolsSupported = false;
        opts.onEvent?.('Native tools rejected (HTTP 400); switching to JSON-block mode');
        emitTool('warn', 'JSON fallback', 'HTTP 400 rejecting native tools');
        try {
          res = await opts.shield.chat({ messages: checkpoint.messages, ...chatExtras });
        } catch (retryErr) {
          if (isAbort(retryErr, opts.signal)) return finish(false, 'Cancelled.', 'skipped');
          await persist('failed');
          throw retryErr;
        }
      } else {
        await persist('failed');
        throw err;
      }
    }

    if (checkpoint.tokensUsed.total === prevTotal && res.usage.total > 0) {
      checkpoint.tokensUsed = {
        prompt: checkpoint.tokensUsed.prompt + res.usage.prompt,
        completion: checkpoint.tokensUsed.completion + res.usage.completion,
        total: checkpoint.tokensUsed.total + res.usage.total,
      };
    }
    const providerId = opts.shield.getActiveProviderId() ?? res.providerId;
    if (providerId) checkpoint.activeProviderId = providerId;
    checkpoint.messages.push({
      role: 'assistant',
      content: res.content || '',
      ...(res.toolCalls && res.toolCalls.length > 0 ? { tool_calls: res.toolCalls } : {}),
    });

    const items = parseActionItems(res, mcpNames);
    if (items.length === 0) {
      emitTool('warn', 'Invalid action', 'expected JSON tool call', false);
      pushFeedback('Invalid action. Reply with one JSON object: {"tool":"read|patch|write_new|glob|grep|web_fetch|subagent|run|done",...}.', firstToolCallId(res));
      await persist('running');
      continue;
    }

    const doneItem = items.length === 1 ? items[0] : undefined;
    if (doneItem && doneItem.action.tool === 'done') {
      const action = doneItem.action;
      if (opts.planOnly) {
        emitTool('done', 'Plan ready', 'read-only — no files edited', true);
        const result = await finish(true, action.summary, 'skipped');
        return { ...result, plan: action.summary, filesChanged: [] };
      }
      const verifyCmds = opts.mode === 'fast' ? [] : [stack.buildCmd, stack.testCmd].filter((c): c is string => c !== undefined);
      if (verifyCmds.length === 0) {
        emitTool('done', 'Done', action.summary, true);
        return finish(true, action.summary, 'skipped');
      }

      let failedMsg: string | undefined;
      for (const cmd of verifyCmds) {
        if (opts.signal?.aborted) return finish(false, 'Cancelled.', 'skipped');
        opts.onEvent?.(`Verifying: ${cmd}`);
        emitTool('run', 'Verify', cmd);
        const exec = await executeGuarded(cmd, { cwd: opts.projectRoot, confirm: opts.confirm });
        if (exec.blocked || exec.deniedByUser || exec.timedOut || exec.exitCode !== 0) {
          const trimmed = trimErrorLog([exec.stderr, exec.stdout].filter(Boolean).join('\n'));
          lastError = trimmed.summary;
          failedMsg = `Self-test "${cmd}" failed:\n${trimmed.summary}\n${trimmed.snippet}`;
          break;
        }
      }
      if (!failedMsg) {
        emitTool('done', 'Verified', action.summary, true);
        return finish(true, action.summary, 'passed');
      }

      opts.onEvent?.(`Verification failed: ${lastError}`);
      emitTool('error', 'Verify failed', lastError, false);
      if (retriesUsed >= maxRetries) return finish(false, `Verification failed after ${retriesUsed} retries: ${lastError}`, 'failed');
      retriesUsed += 1;
      pushFeedback(`${failedMsg}\n(Retry ${retriesUsed}/${maxRetries})`, doneItem.toolCallId, 'done');
      await persist('running');
      continue;
    }

    if (items.length >= 2 && items.every((it) => isReadOnlyAction(it.action))) {
      emitTool('info', `Parallel (${items.length} reads)`, items.map((it) => it.action.tool).join(', '), true);
      const fetchAllowed = new Map<number, boolean>();
      if (opts.confirm) {
        for (let idx = 0; idx < items.length; idx += 1) {
          const act = items[idx]!.action;
          if (act.tool === 'web_fetch') {
            if (opts.signal?.aborted) return finish(false, 'Cancelled.', 'skipped');
            const ok = await opts.confirm({
              command: `web_fetch ${act.url}`,
              verdict: 'confirm',
              risk: 'medium',
              reasons: ['Outbound HTTP fetch'],
            });
            fetchAllowed.set(idx, ok);
          }
        }
      }
      const results = await Promise.all(
        items.map((it, idx) => executeSingleAction(it.action, fetchAllowed.get(idx))),
      );
      if (results.some((r) => r.aborted) || opts.signal?.aborted) {
        return finish(false, 'Cancelled.', 'skipped');
      }
      results.forEach((r, idx) => pushFeedback(r.feedback, items[idx]!.toolCallId, r.toolName));
      await persist('running');
      continue;
    }

    for (const item of items) {
      if (opts.signal?.aborted) return finish(false, 'Cancelled.', 'skipped');
      if (item.action.tool === 'done') {
        const result = await finish(true, item.action.summary, 'skipped');
        return opts.planOnly ? { ...result, plan: item.action.summary, filesChanged: [] } : result;
      }
      const outcome = await executeSingleAction(item.action);
      if (outcome.aborted || opts.signal?.aborted) return finish(false, 'Cancelled.', 'skipped');
      pushFeedback(outcome.feedback, item.toolCallId, outcome.toolName);
    }
    await persist('running');
  }

  return finish(
    false,
    lastError ? `Step limit (${maxSteps}) reached: ${lastError}` : `Step limit (${maxSteps}) reached without completion`,
    lastError ? 'failed' : 'skipped',
  );
}
