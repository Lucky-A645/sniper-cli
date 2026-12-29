import { spawn, type ChildProcessWithoutNullStreams } from 'node:child_process';
import type { FirewallAssessment } from './firewall.js';
import { normalizeBaseUrl, scrubSecrets, type McpServerConfig } from './vault.js';

export interface McpToolDef {
  server: string;
  name: string;
  fullName: string;
  description: string;
  inputSchema?: Record<string, unknown>;
  trusted: boolean;
}

export interface McpCallResult {
  ok: boolean;
  tool: string;
  content: string;
  isError?: boolean;
  blocked?: boolean;
  deniedByUser?: boolean;
  error?: string;
}

export interface McpClientOptions {
  servers: Record<string, McpServerConfig>;
  extraSecrets?: string[];
  defaultTimeoutMs?: number;
  fetchImpl?: typeof fetch;
  confirm?: (assessment: FirewallAssessment) => Promise<boolean>;
  onWarning?: (msg: string) => void;
}

interface PendingRpc {
  resolve: (value: unknown) => void;
  reject: (err: Error) => void;
  timer: ReturnType<typeof setTimeout>;
}

interface McpTransport {
  request(method: string, params: Record<string, unknown>, timeoutMs: number): Promise<unknown>;
  notify(method: string, params?: Record<string, unknown>): Promise<void>;
  close(): Promise<void>;
}

const CLIENT_INFO = { name: 'sniper-cli', version: '0.2.1' };
const PROTOCOL_VERSION = '2024-11-05';
const DEFAULT_TIMEOUT_MS = 30_000;
const MAX_STDERR_CHARS = 2048;

const isObj = (v: unknown): v is Record<string, unknown> =>
  typeof v === 'object' && v !== null && !Array.isArray(v);
const errMsg = (e: unknown): string => (e instanceof Error ? e.message : String(e));

function scrubValue(v: unknown, secrets: string[]): unknown {
  if (typeof v === 'string') return scrubSecrets(v, secrets);
  if (Array.isArray(v)) return v.map((i) => scrubValue(i, secrets));
  if (!isObj(v)) return v;
  return Object.fromEntries(Object.entries(v).map(([k, val]) => [k, scrubValue(val, secrets)]));
}

function collectSecrets(servers: Record<string, McpServerConfig>, extra?: string[]): string[] {
  const set = new Set<string>();
  const add = (v: string): void => {
    const t = v.trim();
    if (t) set.add(t);
  };
  for (const s of extra ?? []) add(s);
  for (const cfg of Object.values(servers)) {
    for (const v of Object.values(cfg.env ?? {})) add(v);
    for (const v of Object.values(cfg.headers ?? {})) {
      add(v);
      const m = /^Bearer\s+(.+)$/i.exec(v.trim());
      if (m?.[1]) add(m[1]);
    }
  }
  return Array.from(set);
}

export function parseMcpToolName(fullName: string): { server: string; tool: string } | null {
  if (!fullName.startsWith('mcp:')) return null;
  const rest = fullName.slice(4);
  const sep = rest.indexOf(':');
  return sep > 0 && sep < rest.length - 1
    ? { server: rest.slice(0, sep), tool: rest.slice(sep + 1) }
    : null;
}

function rpcErrText(err: unknown, secrets: string[]): string {
  if (isObj(err) && typeof err.message === 'string') {
    const code = typeof err.code === 'number' ? ` (${err.code})` : '';
    return scrubSecrets(`MCP error${code}: ${err.message}`, secrets);
  }
  return scrubSecrets(JSON.stringify(err), secrets);
}

function extractContent(result: unknown): { content: string; isError: boolean } {
  if (!isObj(result)) return { content: String(result ?? ''), isError: false };
  const isError = result.isError === true;
  if (Array.isArray(result.content)) {
    const parts = result.content.map((item) =>
      isObj(item) && item.type === 'text' && typeof item.text === 'string'
        ? item.text
        : JSON.stringify(item),
    );
    return { content: parts.join('\n'), isError };
  }
  return { content: JSON.stringify(result.content !== undefined ? result.content : result), isError };
}

function parseSse(body: string, expectedId: number): Record<string, unknown> {
  let last: Record<string, unknown> | undefined;
  for (const block of body.split(/\r?\n\r?\n/)) {
    const raw = block
      .split(/\r?\n/)
      .filter((l) => l.startsWith('data:'))
      .map((l) => l.slice(5).trimStart())
      .join('\n')
      .trim();
    if (!raw || raw === '[DONE]') continue;
    try {
      const parsed: unknown = JSON.parse(raw);
      if (!isObj(parsed)) continue;
      last = parsed;
      if (parsed.id === expectedId) return parsed;
    } catch {
      // Skip non-JSON SSE event.
    }
  }
  if (last) return last;
  throw new Error('MCP SSE response contained no valid JSON-RPC payload');
}

function createStdioTransport(cfg: McpServerConfig, secrets: string[]): McpTransport {
  const command = cfg.command?.trim();
  if (!command) throw new Error('MCP stdio server missing command');
  const child: ChildProcessWithoutNullStreams = spawn(command, cfg.args ?? [], {
    shell: false,
    detached: process.platform !== 'win32',
    stdio: ['pipe', 'pipe', 'pipe'],
    env: { ...process.env, ...cfg.env },
  });

  let nextId = 1;
  let stdoutBuf = '';
  let stderrBuf = '';
  let closed = false;
  let closePromise: Promise<void> | undefined;
  const pending = new Map<number, PendingRpc>();

  const settle = (id: number, fn: (p: PendingRpc) => void): void => {
    const p = pending.get(id);
    if (!p) return;
    pending.delete(id);
    clearTimeout(p.timer);
    fn(p);
  };
  const rejectAll = (reason: string): void => {
    const err = new Error(scrubSecrets(reason, secrets));
    for (const p of pending.values()) {
      clearTimeout(p.timer);
      p.reject(err);
    }
    pending.clear();
  };

  child.stdout.setEncoding('utf8');
  child.stdout.on('data', (chunk: string) => {
    stdoutBuf += chunk;
    let nl: number;
    while ((nl = stdoutBuf.indexOf('\n')) !== -1) {
      const line = stdoutBuf.slice(0, nl).trim();
      stdoutBuf = stdoutBuf.slice(nl + 1);
      if (!line) continue;
      let msg: unknown;
      try { msg = JSON.parse(line); } catch { continue; }
      if (!isObj(msg) || typeof msg.id !== 'number') continue;
      settle(msg.id, (p) =>
        msg.error !== undefined ? p.reject(new Error(rpcErrText(msg.error, secrets))) : p.resolve(msg.result),
      );
    }
  });

  child.stderr.setEncoding('utf8');
  child.stderr.on('data', (chunk: string) => {
    stderrBuf = `${stderrBuf}${chunk}`.slice(-MAX_STDERR_CHARS);
  });
  child.on('error', (err) => {
    closed = true;
    rejectAll(`MCP stdio error: ${err.message}`);
  });
  child.on('close', (code, signal) => {
    closed = true;
    const tail = stderrBuf.trim();
    rejectAll(`MCP server exited (code=${code ?? 'null'}, signal=${signal ?? 'null'})${tail ? `: ${tail}` : ''}`);
  });

  return {
    request(method, params, timeoutMs) {
      if (closed) return Promise.reject(new Error('MCP stdio transport is closed'));
      const id = nextId++;
      return new Promise<unknown>((resolve, reject) => {
        const timer = setTimeout(
          () => settle(id, (p) => p.reject(new Error(`MCP request "${method}" timed out after ${timeoutMs}ms`))),
          timeoutMs,
        );
        pending.set(id, { resolve, reject, timer });
        child.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', id, method, params })}\n`, (err) => {
          if (err) settle(id, (p) => p.reject(new Error(scrubSecrets(`MCP stdin write failed: ${err.message}`, secrets))));
        });
      });
    },
    notify(method, params) {
      if (closed) return Promise.resolve();
      const body = JSON.stringify({ jsonrpc: '2.0', method, ...(params ? { params } : {}) });
      return new Promise<void>((resolve) => child.stdin.write(`${body}\n`, () => resolve()));
    },
    close() {
      if (closePromise) return closePromise;
      closed = true;
      rejectAll('MCP transport closed');
      closePromise = new Promise<void>((resolve) => {
        const pid = child.pid;
        if (!pid || child.exitCode !== null || child.signalCode !== null) return resolve();
        const finish = (): void => { clearTimeout(forceTimer); resolve(); };
        const forceTimer = setTimeout(() => {
          if (child.exitCode === null && process.platform !== 'win32') {
            try {
              process.kill(-pid, 'SIGKILL');
            } catch (err) {
              if ((err as NodeJS.ErrnoException).code !== 'ESRCH') child.kill('SIGKILL');
            }
          }
          resolve();
        }, 1500);
        forceTimer.unref();
        child.once('close', finish);
        try { child.stdin.end(); } catch { /* Broken pipe. */ }
        try {
          if (process.platform === 'win32') {
            spawn('taskkill', ['/pid', String(pid), '/T', '/F'], { shell: false, stdio: 'ignore' }).unref();
          } else {
            process.kill(-pid, 'SIGTERM');
          }
        } catch {
          finish();
        }
      });
      return closePromise;
    },
  };
}

function createHttpTransport(
  cfg: McpServerConfig,
  secrets: string[],
  fetchImpl: typeof fetch,
  defaultTimeoutMs: number,
): McpTransport {
  const url = normalizeBaseUrl(cfg.url ?? '');
  let sessionId: string | undefined;
  let nextId = 1;

  const post = async (
    payload: Record<string, unknown>,
    timeoutMs: number,
    expectedId?: number,
  ): Promise<unknown> => {
    const headers: Record<string, string> = {
      'Content-Type': 'application/json',
      Accept: 'application/json, text/event-stream',
      ...cfg.headers,
      ...(sessionId ? { 'Mcp-Session-Id': sessionId } : {}),
    };
    let res: Response;
    try {
      res = await fetchImpl(url, { method: 'POST', headers, body: JSON.stringify(payload), signal: AbortSignal.timeout(timeoutMs) });
    } catch (err) {
      throw new Error(scrubSecrets(`MCP HTTP error: ${errMsg(err)}`, secrets));
    }
    const sid = res.headers.get('mcp-session-id')?.trim();
    if (sid) sessionId = sid;
    if (!res.ok) {
      const body = scrubSecrets(await res.text().catch(() => ''), secrets).trim().slice(0, 200);
      throw new Error(body ? `MCP HTTP ${res.status}: ${body}` : `MCP HTTP ${res.status}`);
    }
    if (expectedId === undefined) return undefined;

    const text = await res.text();
    const ct = res.headers.get('content-type') ?? '';
    let parsed: Record<string, unknown>;
    if (ct.includes('text/event-stream') || /^\s*(?:event:|data:)/.test(text)) {
      parsed = parseSse(text, expectedId);
    } else {
      let json: unknown;
      try { json = JSON.parse(text); } catch { throw new Error('MCP HTTP response contained invalid JSON'); }
      if (!isObj(json)) throw new Error('MCP HTTP response must be a JSON object');
      parsed = json;
    }
    if (parsed.error !== undefined) throw new Error(rpcErrText(parsed.error, secrets));
    return parsed.result;
  };

  return {
    request(method, params, timeoutMs) {
      const id = nextId++;
      return post({ jsonrpc: '2.0', id, method, params }, timeoutMs, id);
    },
    notify: async (method, params) => {
      await post({ jsonrpc: '2.0', method, ...(params ? { params } : {}) }, cfg.timeoutMs ?? defaultTimeoutMs);
    },
    close: () => Promise.resolve(),
  };
}

export class McpManager {
  private readonly servers: Record<string, McpServerConfig>;
  private readonly secrets: string[];
  private readonly defaultTimeoutMs: number;
  private readonly fetchImpl: typeof fetch;
  private readonly confirm?: (assessment: FirewallAssessment) => Promise<boolean>;
  private readonly onWarning?: (msg: string) => void;
  private readonly transports = new Map<string, McpTransport>();
  private readonly toolsByServer = new Map<string, McpToolDef[]>();

  constructor(opts: McpClientOptions) {
    this.servers = opts.servers;
    this.secrets = collectSecrets(opts.servers, opts.extraSecrets);
    this.defaultTimeoutMs = opts.defaultTimeoutMs ?? DEFAULT_TIMEOUT_MS;
    this.fetchImpl = opts.fetchImpl ?? fetch;
    this.confirm = opts.confirm;
    this.onWarning = opts.onWarning;
  }

  private makeTransport(cfg: McpServerConfig): McpTransport {
    return cfg.transport === 'stdio'
      ? createStdioTransport(cfg, this.secrets)
      : createHttpTransport(cfg, this.secrets, this.fetchImpl, this.defaultTimeoutMs);
  }

  private async handshake(name: string, cfg: McpServerConfig, transport: McpTransport): Promise<McpToolDef[]> {
    const timeoutMs = cfg.timeoutMs ?? this.defaultTimeoutMs;
    await transport.request('initialize', { protocolVersion: PROTOCOL_VERSION, capabilities: {}, clientInfo: CLIENT_INFO }, timeoutMs);
    await transport.notify('notifications/initialized');
    const list = await transport.request('tools/list', {}, timeoutMs);
    const items = isObj(list) && Array.isArray(list.tools) ? list.tools : [];
    const tools: McpToolDef[] = [];
    for (const item of items) {
      if (!isObj(item) || typeof item.name !== 'string' || !item.name.trim()) continue;
      tools.push({
        server: name,
        name: item.name,
        fullName: `mcp:${name}:${item.name}`,
        description: typeof item.description === 'string' ? item.description : '',
        ...(isObj(item.inputSchema) ? { inputSchema: item.inputSchema } : {}),
        trusted: cfg.trusted === true,
      });
    }
    return tools;
  }

  private async connectServer(name: string, cfg: McpServerConfig): Promise<McpToolDef[]> {
    const prev = this.transports.get(name);
    if (prev) { this.transports.delete(name); await prev.close(); }
    const transport = this.makeTransport(cfg);
    try {
      const tools = await this.handshake(name, cfg, transport);
      this.transports.set(name, transport);
      this.toolsByServer.set(name, tools);
      return tools;
    } catch (err) {
      await transport.close();
      throw new Error(scrubSecrets(errMsg(err), this.secrets));
    }
  }

  async connectAll(): Promise<McpToolDef[]> {
    for (const [name, cfg] of Object.entries(this.servers)) {
      if (cfg.enabled === false) continue;
      try { await this.connectServer(name, cfg); } catch (err) {
        this.onWarning?.(scrubSecrets(`MCP server "${name}" failed: ${errMsg(err)}`, this.secrets));
      }
    }
    return this.listTools();
  }

  listTools(): McpToolDef[] {
    return Array.from(this.toolsByServer.values()).flat();
  }

  async callTool(
    fullName: string,
    args: Record<string, unknown>,
    opts?: { confirm?: (assessment: FirewallAssessment) => Promise<boolean> },
  ): Promise<McpCallResult> {
    const parsed = parseMcpToolName(fullName);
    if (!parsed) return { ok: false, tool: fullName, content: '', error: `Invalid MCP tool name: ${fullName}` };
    const cfg = this.servers[parsed.server];
    if (!cfg || cfg.enabled === false) {
      return { ok: false, tool: fullName, content: '', error: `Unknown or disabled MCP server: ${parsed.server}` };
    }
    const scrubbedArgs = scrubValue(args, this.secrets) as Record<string, unknown>;
    if (cfg.trusted !== true) {
      const confirmFn = opts?.confirm ?? this.confirm;
      const assessment: FirewallAssessment = {
        command: `${fullName} ${scrubSecrets(JSON.stringify(scrubbedArgs), this.secrets)}`.slice(0, 200),
        verdict: 'confirm',
        risk: 'medium',
        reasons: [`External MCP tool call on "${parsed.server}"`],
      };
      if (!confirmFn || !(await confirmFn(assessment))) {
        return { ok: false, tool: fullName, content: '', blocked: true, deniedByUser: true, error: 'Firewall denied MCP tool call' };
      }
    }
    try {
      let transport = this.transports.get(parsed.server);
      if (!transport) {
        await this.connectServer(parsed.server, cfg);
        transport = this.transports.get(parsed.server)!;
      }
      const res = await transport.request('tools/call', { name: parsed.tool, arguments: scrubbedArgs }, cfg.timeoutMs ?? this.defaultTimeoutMs);
      const { content, isError } = extractContent(res);
      const clean = scrubSecrets(content, this.secrets);
      return isError ? { ok: false, tool: fullName, content: clean, isError: true, error: clean } : { ok: true, tool: fullName, content: clean };
    } catch (err) {
      return { ok: false, tool: fullName, content: '', error: scrubSecrets(errMsg(err), this.secrets) };
    }
  }

  async testServer(name: string): Promise<{ ok: boolean; tools: McpToolDef[]; error?: string }> {
    const cfg = this.servers[name];
    if (!cfg) return { ok: false, tools: [], error: `Unknown MCP server: ${name}` };
    let transport: McpTransport | undefined;
    try {
      transport = this.makeTransport(cfg);
      return { ok: true, tools: await this.handshake(name, cfg, transport) };
    } catch (err) {
      return { ok: false, tools: [], error: scrubSecrets(errMsg(err), this.secrets) };
    } finally {
      await transport?.close();
    }
  }

  async closeAll(): Promise<void> {
    const active = Array.from(this.transports.values());
    this.transports.clear();
    await Promise.allSettled(active.map((t) => t.close()));
  }
}
