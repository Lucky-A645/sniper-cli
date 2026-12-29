import { randomBytes } from 'node:crypto';
import { access, readFile } from 'node:fs/promises';
import path from 'node:path';
import { executeGuarded, type FirewallAssessment } from './firewall.js';
import { parseMcpToolName, type McpManager, type McpToolDef } from './mcp.js';
import { applyPatch, writeNewFile } from './patcher.js';
import { smartRead, trimErrorLog } from './reader.js';
import { globFiles, grepRepo, loadProjectMemory } from './search.js';
import type { ChatResponse, ImmortalShield } from './shield.js';
import type { ToolEventKind } from './ui.js';
import { saveCheckpoint, type AgentMode, type CheckpointState, type TokenUsage } from './vault.js';

export type StackKind = 'web' | 'node' | 'python' | 'android' | 'unknown';
export interface StackInfo { kind: StackKind; framework?: string; buildCmd?: string; testCmd?: string; }

export type ParsedAction =
  | { tool: 'read'; path: string; startLine?: number; endLine?: number }
  | { tool: 'patch'; path: string; target: string; replacement: string }
  | { tool: 'write_new'; path: string; content: string }
  | { tool: 'glob'; pattern: string }
  | { tool: 'grep'; query: string; glob?: string; ignoreCase?: boolean }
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
  toolDef('run', 'Execute a shell command through the safety firewall.', { command: { type: 'string' } }, ['command']),
  toolDef('done', 'Finish the task and trigger self-test verification.', { summary: { type: 'string' } }, ['summary']),
];

const TOOL_ALIASES: Record<string, ParsedAction['tool']> = {
  read: 'read', read_file: 'read',
  patch: 'patch', apply_patch: 'patch',
  write_new: 'write_new', write_new_file: 'write_new',
  glob: 'glob', glob_files: 'glob', find_files: 'glob',
  grep: 'grep', grep_repo: 'grep', search_code: 'grep',
  mcp: 'mcp',
  run: 'run', run_command: 'run',
  done: 'done', finish: 'done',
};

const PLAN_READONLY_NAMES = new Set(['read', 'glob', 'grep', 'done']);
const PLAN_BLOCK_MSG = 'Blocked: /plan mode is read-only. Only read, glob, grep, trusted MCP, and done are allowed.';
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
  if (tool === 'mcp') {
    const rawName = isStr(a.fullName, true) ? a.fullName : isStr(a.name, true) ? a.name : '';
    const fullName = rawName ? resolveMcpFullName(rawName, mcpNames) : null;
    return fullName ? { tool: 'mcp', fullName, args: extractMcpArgs(a, true) } : null;
  }
  if (tool === 'run') return isStr(a.command, true) ? { tool, command: a.command } : null;
  return typeof a.summary === 'string' ? { tool: 'done', summary: a.summary } : null;
}

export function parseActionFromResponse(
  res: Pick<ChatResponse, 'content' | 'toolCalls'>,
  mcpNames?: Map<string, string>,
): ParsedAction | null {
  const first = Array.isArray(res.toolCalls) ? res.toolCalls[0] : undefined;
  if (isObj(first) && isObj(first.function)) {
    const args = typeof first.function.arguments === 'string'
      ? parseJsonObj(first.function.arguments)
      : isObj(first.function.arguments) ? first.function.arguments : null;
    if (args) {
      const parsed = validateAction(first.function.name, args, mcpNames);
      if (parsed) return parsed;
    }
  }

  const content = res.content;
  if (!content) return null;
  const fromObj = (obj: Record<string, unknown> | null) =>
    obj ? validateAction(obj.tool ?? obj.action ?? obj.type, obj, mcpNames) : null;

  for (const m of content.matchAll(/```(?:json)?\s*([\s\S]*?)```/gi)) {
    const action = fromObj(parseJsonObj((m[1] ?? '').trim()));
    if (action) return action;
  }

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
      if (action) return action;
      start = -1;
    }
  }
  return null;
}

function buildSystemPrompt(
  mode: Exclude<AgentMode, 'auto'>,
  stack: StackInfo,
  extra?: { planOnly?: boolean; memory?: string; mcpTools?: McpToolDef[] },
): string {
  const stackDesc = [stack.kind, stack.framework && `(${stack.framework})`, stack.buildCmd && `build="${stack.buildCmd}"`, stack.testCmd && `test="${stack.testCmd}"`]
    .filter(Boolean).join(' ');
  const lines = [
    `You are sniper-cli in ${extra?.planOnly ? 'read-only /plan' : mode} mode. Stack: ${stackDesc}.`,
    extra?.planOnly
      ? 'Inspect with read, glob, grep (and trusted MCP tools), then call done({summary}) with a crisp step-by-step plan and target files. Do NOT edit files or run commands.'
      : 'Call one tool per turn. Always patch existing files (never full rewrites); use write_new only for brand-new files. Read minimal ranges first.',
    extra?.planOnly
      ? 'Tools: read({path,startLine?,endLine?}), glob({pattern}), grep({query,glob?,ignoreCase?}), done({summary}).'
      : 'Tools: read({path,startLine?,endLine?}), patch({path,target,replacement}), write_new({path,content}), glob({pattern}), grep({query,glob?,ignoreCase?}), run({command}), done({summary}).',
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
  const activeTools: unknown[] = opts.planOnly
    ? LOOP_TOOLS.filter((d) => isObj(d) && isObj(d.function) && isStr(d.function.name) && PLAN_READONLY_NAMES.has(d.function.name))
    : [...LOOP_TOOLS];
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
  const systemPrompt = buildSystemPrompt(opts.mode, stack, { planOnly: opts.planOnly, memory, mcpTools });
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
    await saveCheckpoint(checkpoint, opts.vaultDir);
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

  while (checkpoint.step < maxSteps) {
    checkpoint.step += 1;
    opts.onEvent?.(`Step ${checkpoint.step}/${maxSteps} (${opts.mode})`);
    const prevTotal = checkpoint.tokensUsed.total;
    const vaultOpt = opts.vaultDir !== undefined ? { vaultDir: opts.vaultDir } : {};
    let res: ChatResponse;
    try {
      res = await opts.shield.chat({ messages: checkpoint.messages, ...(toolsSupported ? { tools: activeTools } : {}), checkpoint, ...vaultOpt });
    } catch (err) {
      if (toolsSupported && isToolUnsupported(err)) {
        toolsSupported = false;
        opts.onEvent?.('Native tools rejected (HTTP 400); switching to JSON-block mode');
        emitTool('warn', 'JSON fallback', 'HTTP 400 rejecting native tools');
        res = await opts.shield.chat({ messages: checkpoint.messages, checkpoint, ...vaultOpt });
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

    const toolCallId = firstToolCallId(res);
    const action = parseActionFromResponse(res, mcpNames);
    if (!action) {
      emitTool('warn', 'Invalid action', 'expected JSON tool call', false);
      pushFeedback('Invalid action. Reply with one JSON object: {"tool":"read|patch|write_new|glob|grep|run|done",...}.', toolCallId);
      await persist('running');
      continue;
    }

    if (action.tool === 'done') {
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
      pushFeedback(`${failedMsg}\n(Retry ${retriesUsed}/${maxRetries})`, toolCallId, 'done');
      await persist('running');
      continue;
    }

    if (
      opts.planOnly &&
      (action.tool === 'patch' || action.tool === 'write_new' || action.tool === 'run' || (action.tool === 'mcp' && !mcpByFull.get(action.fullName)?.trusted))
    ) {
      emitTool('warn', 'Blocked (/plan)', action.tool === 'mcp' ? action.fullName : action.tool, false);
      pushFeedback(PLAN_BLOCK_MSG, toolCallId, action.tool === 'mcp' ? action.fullName : action.tool);
      await persist('running');
      continue;
    }

    try {
      if (action.tool === 'read') {
        const result = await smartRead(opts.projectRoot, action.path, {
          ...(action.startLine !== undefined ? { startLine: action.startLine } : {}),
          ...(action.endLine !== undefined ? { endLine: action.endLine } : {}),
        });
        emitTool('read', action.path, action.startLine !== undefined ? `L${action.startLine}-${action.endLine ?? ''}` : undefined, true);
        pushFeedback(JSON.stringify(result), toolCallId, 'read');
      } else if (action.tool === 'glob') {
        const result = await globFiles(opts.projectRoot, action.pattern);
        emitTool('glob', action.pattern, `${result.matches.length} file(s)`, true);
        pushFeedback(JSON.stringify(result), toolCallId, 'glob');
      } else if (action.tool === 'grep') {
        const result = await grepRepo(opts.projectRoot, action.query, {
          ...(action.glob !== undefined ? { glob: action.glob } : {}),
          ...(action.ignoreCase !== undefined ? { ignoreCase: action.ignoreCase } : {}),
        });
        emitTool('grep', action.query, `${result.matches.length} match(es)`, true);
        pushFeedback(JSON.stringify(result), toolCallId, 'grep');
      } else if (action.tool === 'mcp') {
        if (!opts.mcp) {
          emitTool('error', action.fullName, 'MCP not configured', false);
          pushFeedback('MCP manager is not configured.', toolCallId, action.fullName);
        } else {
          const result = await opts.mcp.callTool(action.fullName, action.args, { confirm: opts.confirm });
          const safe = result.content.length > 4000 ? { ...result, content: `${result.content.slice(0, 4000)}\n... (truncated)` } : result;
          emitTool('mcp', action.fullName, result.ok ? 'ok' : (result.error ?? (result.deniedByUser ? 'denied' : 'failed')), result.ok);
          pushFeedback(JSON.stringify(safe), toolCallId, action.fullName);
        }
      } else if (action.tool === 'patch') {
        const result = await applyPatch(opts.projectRoot, action.path, action.target, action.replacement, { color: opts.color });
        filesChanged.add(result.relPath);
        emitTool('patch', result.relPath, undefined, true);
        opts.onDiff?.(result.diff);
        pushFeedback(`Patched ${result.relPath}`, toolCallId, 'patch');
      } else if (action.tool === 'write_new') {
        const result = await writeNewFile(opts.projectRoot, action.path, action.content, { color: opts.color });
        filesChanged.add(result.relPath);
        emitTool('write_new', result.relPath, undefined, true);
        opts.onDiff?.(result.diff);
        pushFeedback(`Created ${result.relPath}`, toolCallId, 'write_new');
      } else {
        const exec = await executeGuarded(action.command, { cwd: opts.projectRoot, confirm: opts.confirm });
        const runOk = !exec.blocked && !exec.deniedByUser && !exec.timedOut && exec.exitCode === 0;
        const runDetail = exec.blocked ? 'blocked' : exec.deniedByUser ? 'denied' : exec.timedOut ? 'timeout' : runOk ? 'ok' : `exit ${exec.exitCode}`;
        emitTool('run', action.command, runDetail, runOk);
        if (exec.blocked || exec.deniedByUser) {
          pushFeedback(exec.stderr || 'Command blocked by firewall.', toolCallId, 'run');
        } else if (exec.timedOut || exec.exitCode !== 0) {
          const trimmed = trimErrorLog([exec.stderr, exec.stdout].filter(Boolean).join('\n'));
          pushFeedback(`${exec.timedOut ? 'Timed out' : `Exit code ${exec.exitCode}`}:\n${trimmed.summary}\n${trimmed.snippet}`, toolCallId, 'run');
        } else {
          const out = [exec.stdout, exec.stderr].filter(Boolean).join('\n').trim();
          pushFeedback(out ? `OK\n${clipOutput(out)}` : 'OK', toolCallId, 'run');
        }
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      emitTool('error', action.tool, msg, false);
      pushFeedback(`Tool error (${action.tool}): ${msg}`, toolCallId, action.tool);
    }
    await persist('running');
  }

  return finish(
    false,
    lastError ? `Step limit (${maxSteps}) reached: ${lastError}` : `Step limit (${maxSteps}) reached without completion`,
    lastError ? 'failed' : 'skipped',
  );
}
