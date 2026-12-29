import { createHash, randomBytes } from 'node:crypto';
import { realpathSync } from 'node:fs';
import { chmod, mkdir, readdir, readFile, rename, stat, unlink, writeFile } from 'node:fs/promises';
import { homedir } from 'node:os';
import * as path from 'node:path';

export type AgentMode = 'fast' | 'loop' | 'orchestrator' | 'auto';
export type ProviderProtocol = 'openai' | 'anthropic' | 'gemini';
export type EffortLevel = 'off' | 'low' | 'medium' | 'high' | 'max';
export type UiTheme = 'sniper' | 'oled' | 'amber' | 'minimal';

export interface ProviderConfig {
  id: string;
  name: string;
  baseUrl: string;
  apiKey: string;
  model: string;
  priority: number;
  enabled?: boolean;
  protocol?: ProviderProtocol;
  extraHeaders?: Record<string, string>;
}

export interface McpServerConfig {
  transport: 'stdio' | 'http';
  command?: string;
  args?: string[];
  env?: Record<string, string>;
  url?: string;
  headers?: Record<string, string>;
  trusted?: boolean;
  enabled?: boolean;
  timeoutMs?: number;
}

export interface SniperConfig {
  version: 1;
  mode: AgentMode;
  maxRetries: number;
  maxTokensBudget: number;
  providers: ProviderConfig[];
  mcpServers?: Record<string, McpServerConfig>;
  effort?: EffortLevel;
  theme?: UiTheme;
}

export interface SessionRecord {
  id: string;
  projectRoot: string;
  title: string;
  mode: AgentMode;
  messages: ChatMessage[];
  tokensUsed: TokenUsage;
  activeProviderId?: string;
  createdAt: string;
  updatedAt: string;
  status: 'running' | 'paused' | 'completed' | 'failed';
}

export interface ChatMessage {
  role: 'system' | 'user' | 'assistant' | 'tool';
  content: string;
  name?: string;
  tool_call_id?: string;
  tool_calls?: unknown[];
}

export interface TokenUsage {
  prompt: number;
  completion: number;
  total: number;
}

export interface CheckpointState {
  id: string;
  projectRoot: string;
  mode: AgentMode;
  task: string;
  step: number;
  messages: ChatMessage[];
  completedFiles: string[];
  tokensUsed: TokenUsage;
  activeProviderId?: string;
  updatedAt: string;
  status: 'running' | 'paused' | 'completed' | 'failed';
}

export const PRESET_PROVIDERS: ReadonlyArray<{
  id: string;
  name: string;
  baseUrl: string;
  protocol: ProviderProtocol;
  group: 'cloud' | 'local';
  requiresKey: boolean;
}> = [
  {
    id: 'gemini',
    name: 'Google Gemini',
    baseUrl: 'https://generativelanguage.googleapis.com/v1beta',
    protocol: 'gemini',
    group: 'cloud',
    requiresKey: true,
  },
  {
    id: 'anthropic',
    name: 'Anthropic',
    baseUrl: 'https://api.anthropic.com',
    protocol: 'anthropic',
    group: 'cloud',
    requiresKey: true,
  },
  {
    id: 'openai',
    name: 'OpenAI',
    baseUrl: 'https://api.openai.com/v1',
    protocol: 'openai',
    group: 'cloud',
    requiresKey: true,
  },
  {
    id: 'nvidia',
    name: 'NVIDIA NIM',
    baseUrl: 'https://integrate.api.nvidia.com/v1',
    protocol: 'openai',
    group: 'cloud',
    requiresKey: true,
  },
  {
    id: 'openrouter',
    name: 'OpenRouter',
    baseUrl: 'https://openrouter.ai/api/v1',
    protocol: 'openai',
    group: 'cloud',
    requiresKey: true,
  },
  {
    id: 'groq',
    name: 'Groq',
    baseUrl: 'https://api.groq.com/openai/v1',
    protocol: 'openai',
    group: 'cloud',
    requiresKey: true,
  },
  {
    id: 'deepseek',
    name: 'DeepSeek',
    baseUrl: 'https://api.deepseek.com/v1',
    protocol: 'openai',
    group: 'cloud',
    requiresKey: true,
  },
  {
    id: 'xai',
    name: 'xAI Grok',
    baseUrl: 'https://api.x.ai/v1',
    protocol: 'openai',
    group: 'cloud',
    requiresKey: true,
  },
  {
    id: 'mistral',
    name: 'Mistral AI',
    baseUrl: 'https://api.mistral.ai/v1',
    protocol: 'openai',
    group: 'cloud',
    requiresKey: true,
  },
  {
    id: 'cerebras',
    name: 'Cerebras',
    baseUrl: 'https://api.cerebras.ai/v1',
    protocol: 'openai',
    group: 'cloud',
    requiresKey: true,
  },
  {
    id: 'together',
    name: 'Together AI',
    baseUrl: 'https://api.together.xyz/v1',
    protocol: 'openai',
    group: 'cloud',
    requiresKey: true,
  },
  {
    id: 'fireworks',
    name: 'Fireworks AI',
    baseUrl: 'https://api.fireworks.ai/inference/v1',
    protocol: 'openai',
    group: 'cloud',
    requiresKey: true,
  },
  {
    id: 'moonshot',
    name: 'Moonshot / Kimi',
    baseUrl: 'https://api.moonshot.ai/v1',
    protocol: 'openai',
    group: 'cloud',
    requiresKey: true,
  },
  {
    id: 'github',
    name: 'GitHub Models',
    baseUrl: 'https://models.inference.ai.azure.com',
    protocol: 'openai',
    group: 'cloud',
    requiresKey: true,
  },
  {
    id: 'ollama',
    name: 'Ollama',
    baseUrl: 'http://localhost:11434/v1',
    protocol: 'openai',
    group: 'local',
    requiresKey: false,
  },
  {
    id: 'lmstudio',
    name: 'LM Studio',
    baseUrl: 'http://localhost:1234/v1',
    protocol: 'openai',
    group: 'local',
    requiresKey: false,
  },
];

export const DEFAULT_CONFIG: SniperConfig = {
  version: 1,
  mode: 'auto',
  maxRetries: 3,
  maxTokensBudget: 6000,
  providers: [],
};

const ENV_FILES = [
  '.env',
  '.env.local',
  '.env.development',
  '.env.production',
  '.env.staging',
  '.env.test',
] as const;

const VALID_MODES = new Set<AgentMode>(['fast', 'loop', 'orchestrator', 'auto']);
const VALID_EFFORTS = new Set<EffortLevel>(['off', 'low', 'medium', 'high', 'max']);
const VALID_THEMES = new Set<UiTheme>(['sniper', 'oled', 'amber', 'minimal']);
const SESSION_ID_RE = /^[a-zA-Z0-9_-]+$/;

const BENIGN_ENV_VALUES = new Set([
  'true',
  'false',
  'null',
  'undefined',
  'development',
  'production',
  'staging',
  'test',
  'localhost',
]);

const PEM_BLOCK_RE =
  /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g;

const BEARER_RE = /\bBearer\s+(?!\[REDACTED\])([A-Za-z0-9._~+/=-]{6,})/gi;

const URL_AUTH_RE =
  /\b(https?|postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp):\/\/[^/\s:@]+:[^/\s@]+@/gi;

const KNOWN_KEY_PREFIX_RE =
  /(?<![A-Za-z0-9])(?:sk-or-v1-|sk-proj-|sk-ant-|sk_live_|pk_live_|rk_live_|github_pat_|nvapi-|glpat-|xoxb-|xoxp-|xoxa-|xoxr-|sk-|gsk_|ghp_|gho_|ghu_|ghs_|ghr_|AIza|AKIA|ASIA|hf_|r8_)[A-Za-z0-9_-]{6,}(?:\.[A-Za-z0-9_-]+)*/g;

const KV_SECRET_RE =
  /((["']?)([A-Za-z0-9_.-]*(?:api[_-]?key|client[_-]?secret|private[_-]?key|access[_-]?token|auth[_-]?token|refresh[_-]?token|id[_-]?token|secret(?:[_-]?key)?|password|passwd|pwd|db[_-]?pass|token)(?:_?\d+)?)\2\s*[:=]\s*)(?:"([^"\r\n]{4,})"|'([^'\r\n]{4,})'|([^\s"'&,;)}\]\r\n]{4,}))/gi;

const BENIGN_KV_VALUES = new Set(['true', 'false', 'null', 'undefined']);

const URL_CREDENTIAL_RE = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\/([^/\s:@]+):([^/\s@]+)@/;

const ENV_LINE_RE = /^\s*(?:export\s+)?[A-Za-z_][A-Za-z0-9_.-]*\s*=\s*(.*)$/;

function isEnoent(err: unknown): boolean {
  return (err as NodeJS.ErrnoException | null)?.code === 'ENOENT';
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

async function tightenFileMode(filePath: string): Promise<void> {
  if (process.platform === 'win32') return;
  const info = await stat(filePath);
  if ((info.mode & 0o077) !== 0) {
    await chmod(filePath, 0o600);
  }
}

async function atomicWriteJson(filePath: string, data: unknown): Promise<void> {
  const tmpPath = `${filePath}.${process.pid}.${randomBytes(6).toString('hex')}.tmp`;
  const payload = `${JSON.stringify(data, null, 2)}\n`;
  try {
    await writeFile(tmpPath, payload, { encoding: 'utf8', mode: 0o600 });
    if (process.platform !== 'win32') {
      await chmod(tmpPath, 0o600);
    }
    await rename(tmpPath, filePath);
    if (process.platform !== 'win32') {
      await chmod(filePath, 0o600);
    }
  } catch (err) {
    await unlink(tmpPath).catch(() => {});
    throw err;
  }
}

function cloneDefaultConfig(): SniperConfig {
  return {
    version: 1,
    mode: DEFAULT_CONFIG.mode,
    maxRetries: DEFAULT_CONFIG.maxRetries,
    maxTokensBudget: DEFAULT_CONFIG.maxTokensBudget,
    providers: [],
  };
}

const VALID_PROTOCOLS = new Set<ProviderProtocol>(['openai', 'anthropic', 'gemini']);

function addHeaderSecrets(headers: Record<string, string> | undefined, add: (v: string) => void): void {
  if (!headers) return;
  for (const val of Object.values(headers)) {
    add(val);
    const bearerMatch = /^Bearer\s+(.+)$/i.exec(val.trim());
    if (bearerMatch?.[1]) add(bearerMatch[1]);
  }
}

function normalizeProvider(raw: unknown): ProviderConfig | null {
  if (!isPlainObject(raw)) return null;
  const { id, name, baseUrl, apiKey, model, priority, enabled, protocol, extraHeaders } = raw;
  if (
    typeof id !== 'string' ||
    typeof name !== 'string' ||
    typeof baseUrl !== 'string' ||
    typeof apiKey !== 'string' ||
    typeof model !== 'string' ||
    typeof priority !== 'number' ||
    !Number.isFinite(priority)
  ) {
    return null;
  }
  const normalized: ProviderConfig = { id, name, baseUrl, apiKey, model, priority };
  if (typeof enabled === 'boolean') {
    normalized.enabled = enabled;
  }
  if (typeof protocol === 'string' && VALID_PROTOCOLS.has(protocol as ProviderProtocol)) {
    normalized.protocol = protocol as ProviderProtocol;
  }
  const parsedHeaders = toStringRecord(extraHeaders);
  if (parsedHeaders && Object.keys(parsedHeaders).length > 0) {
    normalized.extraHeaders = parsedHeaders;
  }
  return normalized;
}

function toStringRecord(raw: unknown): Record<string, string> | undefined {
  if (!isPlainObject(raw)) return undefined;
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(raw)) {
    if (typeof v === 'string') out[k] = v;
  }
  return out;
}

function normalizeMcpServer(raw: unknown): McpServerConfig | null {
  if (!isPlainObject(raw)) return null;
  if (raw.transport !== 'stdio' && raw.transport !== 'http') return null;
  const cfg: McpServerConfig = { transport: raw.transport };
  if (typeof raw.command === 'string') cfg.command = raw.command;
  if (Array.isArray(raw.args) && raw.args.every((a) => typeof a === 'string')) {
    cfg.args = [...raw.args];
  }
  const env = toStringRecord(raw.env);
  if (env) cfg.env = env;
  if (typeof raw.url === 'string') cfg.url = raw.url;
  const headers = toStringRecord(raw.headers);
  if (headers) cfg.headers = headers;
  if (typeof raw.trusted === 'boolean') cfg.trusted = raw.trusted;
  if (typeof raw.enabled === 'boolean') cfg.enabled = raw.enabled;
  if (typeof raw.timeoutMs === 'number' && Number.isFinite(raw.timeoutMs) && raw.timeoutMs > 0) {
    cfg.timeoutMs = raw.timeoutMs;
  }
  return cfg;
}

export function normalizeBaseUrl(url: string): string {
  const trimmed = url.trim();
  if (!trimmed) {
    throw new Error('Invalid base URL: URL cannot be empty');
  }
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Error('Invalid base URL: must be a valid http or https URL');
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error(`Invalid base URL protocol "${parsed.protocol}": expected http: or https:`);
  }
  if (!parsed.hostname) {
    throw new Error('Invalid base URL: missing hostname');
  }
  return trimmed.replace(/\/+$/, '');
}

export function getVaultDir(overrideDir?: string): string {
  if (overrideDir !== undefined && overrideDir.trim().length > 0) {
    return path.resolve(overrideDir.trim());
  }
  const envHome = process.env.SNIPER_HOME?.trim();
  if (envHome && envHome.length > 0) {
    return path.resolve(envHome);
  }
  return path.join(homedir(), '.sniper-cli');
}

export function getConfigPath(overrideDir?: string): string {
  return path.join(getVaultDir(overrideDir), 'config.json');
}

function isSameOrInside(target: string, root: string): boolean {
  const rel = path.relative(root, target);
  return rel === '' || (rel !== '..' && !rel.startsWith(`..${path.sep}`) && !path.isAbsolute(rel));
}

function resolveRealPath(inputPath: string): string {
  const resolved = path.resolve(inputPath);
  let current = resolved;
  const missing: string[] = [];
  for (;;) {
    try {
      const real = realpathSync(current);
      return missing.length > 0 ? path.join(real, ...missing.reverse()) : real;
    } catch (err) {
      if (!isEnoent(err)) return resolved;
      const parent = path.dirname(current);
      if (parent === current) return resolved;
      missing.push(path.basename(current));
      current = parent;
    }
  }
}

export function assertNotInsideProject(targetPath: string, projectRoot?: string): void {
  if (!projectRoot) return;
  const resolvedTarget = path.resolve(targetPath);
  const resolvedRoot = path.resolve(projectRoot);
  if (
    isSameOrInside(resolvedTarget, resolvedRoot) ||
    isSameOrInside(resolveRealPath(resolvedTarget), resolveRealPath(resolvedRoot))
  ) {
    throw new Error(`Refusing to store vault data inside project directory: ${resolvedTarget}`);
  }
}

export async function ensureVaultDir(overrideDir?: string, projectRoot?: string): Promise<string> {
  const dir = getVaultDir(overrideDir);
  assertNotInsideProject(dir, projectRoot);
  await mkdir(dir, { recursive: true, mode: 0o700 });
  if (process.platform !== 'win32') {
    await chmod(dir, 0o700);
  }
  return dir;
}

export async function loadConfig(overrideDir?: string): Promise<SniperConfig> {
  const configPath = getConfigPath(overrideDir);
  let rawText: string;
  try {
    await tightenFileMode(configPath);
    rawText = await readFile(configPath, 'utf8');
  } catch (err) {
    if (isEnoent(err)) {
      return cloneDefaultConfig();
    }
    throw err;
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(rawText);
  } catch {
    throw new Error(`Corrupt config file: ${configPath}`);
  }
  if (!isPlainObject(parsed)) {
    throw new Error(`Corrupt config file (expected JSON object): ${configPath}`);
  }

  const mode =
    typeof parsed.mode === 'string' && VALID_MODES.has(parsed.mode as AgentMode)
      ? (parsed.mode as AgentMode)
      : DEFAULT_CONFIG.mode;
  const maxRetries =
    typeof parsed.maxRetries === 'number' &&
    Number.isFinite(parsed.maxRetries) &&
    parsed.maxRetries >= 0
      ? parsed.maxRetries
      : DEFAULT_CONFIG.maxRetries;
  const maxTokensBudget =
    typeof parsed.maxTokensBudget === 'number' &&
    Number.isFinite(parsed.maxTokensBudget) &&
    parsed.maxTokensBudget > 0
      ? parsed.maxTokensBudget
      : DEFAULT_CONFIG.maxTokensBudget;

  const providers: ProviderConfig[] = [];
  if (Array.isArray(parsed.providers)) {
    for (const entry of parsed.providers) {
      const normalized = normalizeProvider(entry);
      if (normalized) providers.push(normalized);
    }
  }

  const mcpServers: Record<string, McpServerConfig> = {};
  if (isPlainObject(parsed.mcpServers)) {
    for (const [name, entry] of Object.entries(parsed.mcpServers)) {
      const normalized = normalizeMcpServer(entry);
      if (normalized) mcpServers[name] = normalized;
    }
  }

  const effort =
    typeof parsed.effort === 'string' && VALID_EFFORTS.has(parsed.effort as EffortLevel)
      ? (parsed.effort as EffortLevel)
      : undefined;
  const theme =
    typeof parsed.theme === 'string' && VALID_THEMES.has(parsed.theme as UiTheme)
      ? (parsed.theme as UiTheme)
      : undefined;

  return {
    version: 1,
    mode,
    maxRetries,
    maxTokensBudget,
    providers,
    ...(Object.keys(mcpServers).length > 0 ? { mcpServers } : {}),
    ...(effort ? { effort } : {}),
    ...(theme ? { theme } : {}),
  };
}

export async function saveConfig(
  config: SniperConfig,
  overrideDir?: string,
  projectRoot?: string,
): Promise<string> {
  const configPath = getConfigPath(overrideDir);
  assertNotInsideProject(configPath, projectRoot);
  await ensureVaultDir(overrideDir, projectRoot);

  let mcpServers: Record<string, McpServerConfig> | undefined;
  if (config.mcpServers) {
    mcpServers = {};
    for (const [name, server] of Object.entries(config.mcpServers)) {
      mcpServers[name] =
        server.transport === 'http' && typeof server.url === 'string'
          ? { ...server, url: normalizeBaseUrl(server.url) }
          : { ...server };
    }
  }

  const effort =
    config.effort && VALID_EFFORTS.has(config.effort) ? config.effort : undefined;
  const theme = config.theme && VALID_THEMES.has(config.theme) ? config.theme : undefined;

  const normalized: SniperConfig = {
    version: 1,
    mode: VALID_MODES.has(config.mode) ? config.mode : DEFAULT_CONFIG.mode,
    maxRetries: config.maxRetries,
    maxTokensBudget: config.maxTokensBudget,
    providers: config.providers.map((p) => ({
      ...p,
      baseUrl: normalizeBaseUrl(p.baseUrl),
    })),
    ...(mcpServers && Object.keys(mcpServers).length > 0 ? { mcpServers } : {}),
    ...(effort ? { effort } : {}),
    ...(theme ? { theme } : {}),
  };

  await atomicWriteJson(configPath, normalized);
  return configPath;
}

export function getCheckpointPath(projectRoot: string, overrideDir?: string): string {
  const hash = createHash('sha256').update(path.resolve(projectRoot)).digest('hex').slice(0, 16);
  return path.join(getVaultDir(overrideDir), 'checkpoints', `${hash}.json`);
}

export async function saveCheckpoint(
  state: CheckpointState,
  overrideDir?: string,
): Promise<string> {
  const checkpointPath = getCheckpointPath(state.projectRoot, overrideDir);
  const checkpointsDir = path.dirname(checkpointPath);
  assertNotInsideProject(checkpointsDir, state.projectRoot);
  assertNotInsideProject(checkpointPath, state.projectRoot);
  await ensureVaultDir(overrideDir, state.projectRoot);
  await mkdir(checkpointsDir, { recursive: true, mode: 0o700 });
  if (process.platform !== 'win32') {
    await chmod(checkpointsDir, 0o700);
  }
  await atomicWriteJson(checkpointPath, state);
  return checkpointPath;
}

export async function loadCheckpoint(
  projectRoot: string,
  overrideDir?: string,
): Promise<CheckpointState | null> {
  const checkpointPath = getCheckpointPath(projectRoot, overrideDir);
  let rawText: string;
  try {
    await tightenFileMode(checkpointPath);
    rawText = await readFile(checkpointPath, 'utf8');
  } catch (err) {
    if (isEnoent(err)) {
      return null;
    }
    throw err;
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(rawText);
  } catch {
    throw new Error(`Corrupt checkpoint file: ${checkpointPath}`);
  }
  if (!isPlainObject(parsed)) {
    throw new Error(`Corrupt checkpoint file (expected JSON object): ${checkpointPath}`);
  }
  return parsed as unknown as CheckpointState;
}

export async function clearCheckpoint(projectRoot: string, overrideDir?: string): Promise<void> {
  const checkpointPath = getCheckpointPath(projectRoot, overrideDir);
  try {
    await unlink(checkpointPath);
  } catch (err) {
    if (!isEnoent(err)) throw err;
  }
}

export function getSessionsDir(overrideDir?: string): string {
  return path.join(getVaultDir(overrideDir), 'sessions');
}

function getSessionPath(id: string, overrideDir?: string): string {
  if (!SESSION_ID_RE.test(id)) {
    throw new Error(`Invalid session id: ${id}`);
  }
  return path.join(getSessionsDir(overrideDir), `${id}.json`);
}

export async function saveSession(
  session: SessionRecord,
  overrideDir?: string,
): Promise<string> {
  const sessionsDir = getSessionsDir(overrideDir);
  const sessionPath = getSessionPath(session.id, overrideDir);
  assertNotInsideProject(sessionsDir, session.projectRoot);
  assertNotInsideProject(sessionPath, session.projectRoot);
  await ensureVaultDir(overrideDir, session.projectRoot);
  await mkdir(sessionsDir, { recursive: true, mode: 0o700 });
  if (process.platform !== 'win32') {
    await chmod(sessionsDir, 0o700);
  }
  await atomicWriteJson(sessionPath, session);
  return sessionPath;
}

export async function loadSession(
  id: string,
  overrideDir?: string,
): Promise<SessionRecord | null> {
  const sessionPath = getSessionPath(id, overrideDir);
  let rawText: string;
  try {
    await tightenFileMode(sessionPath);
    rawText = await readFile(sessionPath, 'utf8');
  } catch (err) {
    if (isEnoent(err)) return null;
    throw err;
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(rawText);
  } catch {
    throw new Error(`Corrupt session file: ${sessionPath}`);
  }
  if (!isPlainObject(parsed)) {
    throw new Error(`Corrupt session file (expected JSON object): ${sessionPath}`);
  }
  return parsed as unknown as SessionRecord;
}

export async function listSessions(
  projectRoot?: string,
  overrideDir?: string,
): Promise<SessionRecord[]> {
  let entries: string[];
  try {
    entries = await readdir(getSessionsDir(overrideDir));
  } catch (err) {
    if (isEnoent(err)) return [];
    throw err;
  }
  const targetRoot = projectRoot ? path.resolve(projectRoot) : undefined;
  const sessions: SessionRecord[] = [];
  for (const name of entries) {
    if (!name.endsWith('.json')) continue;
    const id = name.slice(0, -5);
    if (!SESSION_ID_RE.test(id)) continue;
    let session: SessionRecord | null;
    try {
      session = await loadSession(id, overrideDir);
    } catch (err) {
      if (err instanceof Error) continue;
      throw err;
    }
    if (!session) continue;
    if (targetRoot && path.resolve(session.projectRoot) !== targetRoot) continue;
    sessions.push(session);
  }
  return sessions.sort((a, b) => b.updatedAt.localeCompare(a.updatedAt));
}

export async function deleteSession(id: string, overrideDir?: string): Promise<void> {
  const sessionPath = getSessionPath(id, overrideDir);
  try {
    await unlink(sessionPath);
  } catch (err) {
    if (!isEnoent(err)) throw err;
  }
}

function stripTrailingV1(baseUrl: string): string {
  return baseUrl.replace(/\/+$/, '').replace(/\/v1$/i, '');
}

function resolveGeminiBaseUrl(baseUrl: string): string {
  const norm = baseUrl.replace(/\/+$/, '');
  return /\/v1(?:beta|alpha)?$/i.test(norm) ? norm : `${norm}/v1beta`;
}

export async function fetchModels(
  provider: Pick<ProviderConfig, 'baseUrl' | 'apiKey' | 'protocol' | 'extraHeaders'>,
  fetchImpl?: typeof fetch,
  timeoutMs = 15_000,
): Promise<string[]> {
  const baseUrl = normalizeBaseUrl(provider.baseUrl);
  const protocol: ProviderProtocol = provider.protocol ?? 'openai';
  const apiKey = provider.apiKey.trim();
  const secretSet = new Set<string>();
  const addSecret = (val: string): void => {
    const trimmed = val.trim();
    if (trimmed.length > 0) secretSet.add(trimmed);
  };
  addSecret(apiKey);
  addHeaderSecrets(provider.extraHeaders, addSecret);
  const extraSecrets = Array.from(secretSet);

  let url: string;
  let headers: Record<string, string>;
  if (protocol === 'anthropic') {
    url = `${stripTrailingV1(baseUrl)}/v1/models`;
    headers = {
      Accept: 'application/json',
      ...(apiKey.length > 0 ? { 'x-api-key': apiKey } : {}),
      'anthropic-version': '2023-06-01',
      ...provider.extraHeaders,
    };
  } else if (protocol === 'gemini') {
    url = `${resolveGeminiBaseUrl(baseUrl)}/models`;
    headers = {
      Accept: 'application/json',
      ...(apiKey.length > 0 ? { 'x-goog-api-key': apiKey } : {}),
      ...provider.extraHeaders,
    };
  } else {
    url = `${baseUrl}/models`;
    headers = {
      Accept: 'application/json',
      ...(apiKey.length > 0 ? { Authorization: `Bearer ${apiKey}` } : {}),
      ...provider.extraHeaders,
    };
  }

  let res: Response;
  try {
    res = await (fetchImpl ?? fetch)(url, {
      method: 'GET',
      headers,
      signal: AbortSignal.timeout(timeoutMs),
    });
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    throw new Error(`Failed to fetch models: ${scrubSecrets(msg, extraSecrets)}`);
  }

  if (!res.ok) {
    const body = await res.text().catch(() => '');
    const snippet = scrubSecrets(body, extraSecrets).trim().slice(0, 200);
    throw new Error(
      snippet
        ? `Failed to fetch models (HTTP ${res.status}): ${snippet}`
        : `Failed to fetch models (HTTP ${res.status})`,
    );
  }

  let json: unknown;
  try {
    json = await res.json();
  } catch {
    throw new Error('Failed to fetch models: invalid JSON response');
  }

  const ids = new Set<string>();
  const addId = (val: unknown): void => {
    if (typeof val === 'string') {
      const trimmed = val.trim();
      if (trimmed.length > 0) ids.add(trimmed);
    }
  };

  if (Array.isArray(json)) {
    for (const item of json) addId(item);
  } else if (isPlainObject(json)) {
    if (Array.isArray(json.data)) {
      for (const item of json.data) {
        if (isPlainObject(item)) addId(item.id);
      }
    }
    if (Array.isArray(json.models)) {
      for (const item of json.models) {
        if (!isPlainObject(item)) continue;
        if (protocol === 'gemini') {
          if (
            Array.isArray(item.supportedGenerationMethods) &&
            !item.supportedGenerationMethods.includes('generateContent')
          ) {
            continue;
          }
          if (typeof item.name === 'string') addId(item.name.replace(/^models\//, ''));
          else addId(item.id);
        } else {
          addId(item.name ?? item.id);
        }
      }
    }
  }

  return Array.from(ids).sort((a, b) => a.localeCompare(b));
}

export function collectVaultSecrets(config: SniperConfig): string[] {
  const secrets = new Set<string>();
  const add = (val: string): void => {
    const trimmed = val.trim();
    if (trimmed.length > 0) secrets.add(trimmed);
  };
  for (const provider of config.providers) {
    add(provider.apiKey);
    addHeaderSecrets(provider.extraHeaders, add);
  }
  if (config.mcpServers) {
    for (const server of Object.values(config.mcpServers)) {
      for (const val of Object.values(server.env ?? {})) {
        add(val);
      }
      addHeaderSecrets(server.headers, add);
    }
  }
  return Array.from(secrets);
}

function isUsefulEnvSecret(value: string): boolean {
  if (value.length < 4) return false;
  if (BENIGN_ENV_VALUES.has(value.toLowerCase())) return false;
  if (/^\d{1,5}$/.test(value)) return false;
  return true;
}

function parseEnvValue(rawValue: string): string {
  const trimmed = rawValue.trim();
  if (trimmed.startsWith('"')) {
    let out = '';
    for (let i = 1; i < trimmed.length; i += 1) {
      const ch = trimmed[i];
      if (ch === '\\' && i + 1 < trimmed.length) {
        i += 1;
        out += trimmed[i] ?? '';
        continue;
      }
      if (ch === '"') return out.trim();
      out += ch ?? '';
    }
    return out.trim();
  }
  if (trimmed.startsWith("'")) {
    const end = trimmed.indexOf("'", 1);
    return (end === -1 ? trimmed.slice(1) : trimmed.slice(1, end)).trim();
  }
  return trimmed.replace(/\s+#.*$/, '').trim();
}

export async function loadEnvSecrets(projectRoot: string): Promise<string[]> {
  const secrets = new Set<string>();
  const addSecret = (candidate: string): void => {
    const trimmed = candidate.trim();
    if (isUsefulEnvSecret(trimmed)) secrets.add(trimmed);
  };

  for (const file of ENV_FILES) {
    let content: string;
    try {
      content = await readFile(path.join(projectRoot, file), 'utf8');
    } catch (err) {
      if (isEnoent(err)) continue;
      throw err;
    }

    for (const line of content.split(/\r?\n/)) {
      if (/^\s*#/.test(line)) continue;
      const match = ENV_LINE_RE.exec(line);
      if (!match) continue;
      const rawVal = match[1];
      if (rawVal === undefined) continue;
      const val = parseEnvValue(rawVal);
      if (!val) continue;

      const credMatch = URL_CREDENTIAL_RE.exec(val);
      if (credMatch) {
        const user = credMatch[1] ?? '';
        const pass = credMatch[2] ?? '';
        addSecret(`${user}:${pass}`);
        addSecret(pass);
        try {
          const decoded = decodeURIComponent(pass);
          if (decoded !== pass) addSecret(decoded);
        } catch {
          // Ignore malformed percent-encoding.
        }
      }
      addSecret(val);
    }
  }

  return Array.from(secrets);
}

export function scrubSecrets(input: string, extraSecrets?: string[]): string {
  if (!input) return input;
  let output = input;

  if (extraSecrets && extraSecrets.length > 0) {
    const sorted = Array.from(
      new Set(extraSecrets.filter((s) => s.length >= 4 && s !== '[REDACTED]')),
    ).sort((a, b) => b.length - a.length);
    for (const secret of sorted) {
      output = output.split(secret).join('[REDACTED]');
    }
  }

  output = output.replace(PEM_BLOCK_RE, '[REDACTED]');
  output = output.replace(BEARER_RE, 'Bearer [REDACTED]');
  output = output.replace(URL_AUTH_RE, '$1://[REDACTED]@');
  output = output.replace(KNOWN_KEY_PREFIX_RE, '[REDACTED]');

  output = output.replace(
    KV_SECRET_RE,
    (
      match,
      prefix: string,
      _quote: string,
      key: string,
      dq: string | undefined,
      sq: string | undefined,
      bare: string | undefined,
    ) => {
      if (/tokens?$/i.test(key) && /(?:prompt|completion|total|max|input|output|context|budget|cached|reasoning)[_-]?tokens?$/i.test(key)) {
        return match;
      }
      const val = dq ?? sq ?? bare ?? '';
      if (val === '[REDACTED]' || val.includes('[REDACTED]') || BENIGN_KV_VALUES.has(val.toLowerCase())) {
        return match;
      }
      if (dq !== undefined) return `${prefix}"[REDACTED]"`;
      if (sq !== undefined) return `${prefix}'[REDACTED]'`;
      return `${prefix}[REDACTED]`;
    },
  );

  return output;
}

function scrubUnknown(value: unknown, extraSecrets: string[], keyName?: string): unknown {
  if (typeof value === 'string') {
    if (keyName === 'arguments') {
      try {
        const parsed: unknown = JSON.parse(value);
        if (typeof parsed === 'object' && parsed !== null) {
          return JSON.stringify(scrubUnknown(parsed, extraSecrets));
        }
      } catch {
        // Fall through to raw string scrubbing.
      }
    }
    return scrubSecrets(value, extraSecrets);
  }
  if (Array.isArray(value)) {
    return value.map((item) => scrubUnknown(item, extraSecrets));
  }
  if (isPlainObject(value)) {
    const cloned: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value)) {
      cloned[k] = scrubUnknown(v, extraSecrets, k);
    }
    return cloned;
  }
  return value;
}

export function scrubMessages(messages: ChatMessage[], extraSecrets?: string[]): ChatMessage[] {
  const secrets = extraSecrets ?? [];
  return messages.map((msg) => {
    const cloned: ChatMessage = {
      role: msg.role,
      content: scrubSecrets(msg.content, secrets),
    };
    if (msg.name !== undefined) cloned.name = scrubSecrets(msg.name, secrets);
    if (msg.tool_call_id !== undefined) cloned.tool_call_id = msg.tool_call_id;
    if (msg.tool_calls !== undefined) {
      cloned.tool_calls = msg.tool_calls.map((tc) => scrubUnknown(tc, secrets));
    }
    return cloned;
  });
}
