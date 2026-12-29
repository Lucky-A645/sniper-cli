import {
  normalizeBaseUrl,
  saveCheckpoint,
  scrubMessages,
  scrubSecrets,
  type ChatMessage,
  type CheckpointState,
  type EffortLevel,
  type ProviderConfig,
  type ProviderProtocol,
  type TokenUsage,
} from './vault.js';

export type ShieldEvent =
  | { type: 'attempt'; providerId: string; model: string }
  | {
      type: 'fallback';
      fromProviderId: string;
      toProviderId?: string;
      status?: number;
      retryAfterMs: number;
      reason: string;
    }
  | { type: 'cooldown'; waitMs: number; remainingSec: number; message: string }
  | { type: 'compressed'; compressedCount: number; estimatedTokens: number }
  | { type: 'success'; providerId: string; model: string; tokensUsed: TokenUsage };

export interface ShieldOptions {
  providers: ProviderConfig[];
  extraSecrets?: string[];
  maxTokensBudget?: number;
  maxCooldownWaitMs?: number;
  maxFullCycles?: number;
  baseBackoffMs?: number;
  maxBackoffMs?: number;
  requestTimeoutMs?: number;
  fetchImpl?: typeof fetch;
  sleepImpl?: (ms: number) => Promise<void>;
  nowImpl?: () => number;
  onEvent?: (event: ShieldEvent) => void;
}

export interface ChatRequest {
  messages: ChatMessage[];
  temperature?: number;
  maxTokens?: number;
  tools?: unknown[];
  responseFormat?: unknown;
  checkpoint?: CheckpointState;
  vaultDir?: string;
  effort?: EffortLevel;
  onToken?: (chunk: string) => void;
  onThinking?: (chunk: string) => void;
  signal?: AbortSignal;
}

export interface ChatResponse {
  content: string;
  thinking?: string;
  toolCalls?: unknown[];
  providerId: string;
  model: string;
  usage: TokenUsage;
  fallbackCount: number;
  raw?: unknown;
}

interface ProviderState {
  config: ProviderConfig;
  cooldownUntil: number;
  consecutiveErrors: number;
  lastError?: string;
  lastStatus?: number;
}

const RETRYABLE_STATUSES = new Set([408, 429, 500, 502, 503, 504, 529]);
const AUTH_OR_MODEL_STATUSES = new Set([401, 403, 404]);
const MAX_RETRY_AFTER_MS = 300_000;
const DIET_PREFIX = '[Token Diet:';
const DIET_HEADER_RE = /^\[Token Diet:\s*(\d+)\s+earlier turns? compressed\]\s*(?:\r?\n([\s\S]*))?$/;
const MAX_DIET_LINE_CHARS = 120;
const MAX_DIET_BODY_CHARS = 1200;

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function defaultSleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function scrubValue(value: unknown, secrets: string[]): unknown {
  if (typeof value === 'string') return scrubSecrets(value, secrets);
  if (Array.isArray(value)) return value.map((item) => scrubValue(item, secrets));
  if (isPlainObject(value)) {
    const cloned: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value)) {
      cloned[k] = scrubValue(v, secrets);
    }
    return cloned;
  }
  return value;
}

export function estimateTokens(text: string): number {
  return Math.ceil(text.length / 4);
}

export function estimateMessagesTokens(messages: ChatMessage[]): number {
  let total = 0;
  for (const msg of messages) {
    total += 4;
    total += estimateTokens(msg.content);
    if (msg.name) total += estimateTokens(msg.name);
    if (msg.tool_call_id) total += estimateTokens(msg.tool_call_id);
    if (msg.tool_calls !== undefined) {
      total += estimateTokens(JSON.stringify(msg.tool_calls));
    }
  }
  return total;
}

function summarizeMessageLine(msg: ChatMessage): string {
  const collapsed = msg.content.replace(/\s+/g, ' ').trim();
  const body = collapsed || (msg.tool_calls && msg.tool_calls.length > 0 ? '[tool_calls]' : '');
  const prefix = `${msg.role}: `;
  const budget = Math.max(10, MAX_DIET_LINE_CHARS - prefix.length);
  const snippet = body.length > budget ? `${body.slice(0, budget - 3)}...` : body;
  return `${prefix}${snippet}`;
}

export function compressMessages(
  messages: ChatMessage[],
  maxTokens = 6000,
  keepRecent = 6,
): { messages: ChatMessage[]; compressedCount: number; estimatedTokens: number } {
  const initialTokens = estimateMessagesTokens(messages);
  if (initialTokens <= maxTokens) {
    return {
      messages: messages.map((m) => ({ ...m })),
      compressedCount: 0,
      estimatedTokens: initialTokens,
    };
  }

  const firstUserIdx = messages.findIndex((m) => m.role === 'user');
  const recentStart = Math.max(0, messages.length - Math.max(0, keepRecent));

  let priorDietCount = 0;
  const dietLines: string[] = [];
  const staleIndices = new Set<number>();
  const priorDietIndices = new Set<number>();

  for (let i = 0; i < messages.length; i += 1) {
    const msg = messages[i]!;
    if (msg.role === 'system' && msg.content.startsWith(DIET_PREFIX)) {
      priorDietIndices.add(i);
      const match = DIET_HEADER_RE.exec(msg.content);
      if (match) {
        priorDietCount += Number.parseInt(match[1] ?? '0', 10) || 0;
        const body = match[2]?.trim();
        if (body) {
          for (const line of body.split(/\r?\n/)) {
            if (line.trim()) dietLines.push(line.trim());
          }
        }
      }
      continue;
    }

    const isProtected = msg.role === 'system' || i === firstUserIdx || i >= recentStart;
    if (!isProtected) {
      staleIndices.add(i);
      dietLines.push(summarizeMessageLine(msg));
    }
  }

  if (staleIndices.size === 0 && priorDietIndices.size === 0) {
    return {
      messages: messages.map((m) => ({ ...m })),
      compressedCount: 0,
      estimatedTokens: initialTokens,
    };
  }

  const compressedCount = priorDietCount + staleIndices.size;
  const keptBodyLines: string[] = [];
  let usedChars = 0;
  let omitted = 0;
  for (const line of dietLines) {
    const nextLen = usedChars + (keptBodyLines.length > 0 ? 1 : 0) + line.length;
    if (nextLen > MAX_DIET_BODY_CHARS) {
      omitted += 1;
      continue;
    }
    keptBodyLines.push(line);
    usedChars = nextLen;
  }
  if (omitted > 0) {
    keptBodyLines.push(`... (+${omitted} more omitted)`);
  }

  const dietHeader = `${DIET_PREFIX} ${compressedCount} earlier turns compressed]`;
  const dietMsg: ChatMessage = {
    role: 'system',
    content: keptBodyLines.length > 0 ? `${dietHeader}\n${keptBodyLines.join('\n')}` : dietHeader,
  };

  const result: ChatMessage[] = [];
  let dietInserted = false;
  for (let i = 0; i < messages.length; i += 1) {
    if (staleIndices.has(i) || priorDietIndices.has(i)) {
      if (!dietInserted) {
        result.push(dietMsg);
        dietInserted = true;
      }
      continue;
    }
    result.push({ ...messages[i]! });
  }
  if (!dietInserted) {
    result.unshift(dietMsg);
  }

  let estimated = estimateMessagesTokens(result);
  if (estimated > maxTokens) {
    const latestUserIdx = (() => {
      for (let i = result.length - 1; i >= 0; i -= 1) {
        if (result[i]!.role === 'user') return i;
      }
      return -1;
    })();
    const latestAssistantIdx = (() => {
      for (let i = result.length - 1; i >= 0; i -= 1) {
        if (result[i]!.role === 'assistant') return i;
      }
      return -1;
    })();
    const lastIdx = result.length - 1;

    for (let i = 0; i < result.length && estimated > maxTokens; i += 1) {
      const msg = result[i]!;
      if (
        msg.role === 'system' ||
        i === lastIdx ||
        i === latestUserIdx ||
        i === latestAssistantIdx
      ) {
        continue;
      }
      const maxChars = 160;
      if (msg.content.length > maxChars) {
        msg.content = `${msg.content.slice(0, 120)}... [truncated]`;
        estimated = estimateMessagesTokens(result);
      }
    }

    if (estimated > maxTokens && dietMsg.content !== dietHeader) {
      dietMsg.content = dietHeader;
      estimated = estimateMessagesTokens(result);
    }
  }

  return {
    messages: result,
    compressedCount,
    estimatedTokens: estimated,
  };
}

export function parseRetryAfterMs(
  headerValue: string | null | undefined,
  nowMs?: number,
): number | null {
  if (!headerValue) return null;
  const trimmed = headerValue.trim();
  if (!trimmed) return null;

  if (/^\d+(?:\.\d+)?$/.test(trimmed)) {
    const seconds = Number.parseFloat(trimmed);
    if (!Number.isFinite(seconds) || seconds < 0) return null;
    return Math.min(MAX_RETRY_AFTER_MS, Math.round(seconds * 1000));
  }

  const parsedMs = Date.parse(trimmed);
  if (Number.isNaN(parsedMs)) return null;
  const diff = parsedMs - (nowMs ?? Date.now());
  if (diff <= 0) return null;
  return Math.min(MAX_RETRY_AFTER_MS, Math.round(diff));
}

function extractMessageContent(rawContent: unknown): string {
  if (typeof rawContent === 'string') return rawContent;
  if (Array.isArray(rawContent)) {
    const parts: string[] = [];
    for (const part of rawContent) {
      if (typeof part === 'string') {
        parts.push(part);
      } else if (isPlainObject(part) && typeof part.text === 'string') {
        parts.push(part.text);
      }
    }
    return parts.join('');
  }
  return '';
}

function extractUsage(
  rawUsage: unknown,
  messages: ChatMessage[],
  content: string,
  toolCalls?: unknown[],
): TokenUsage {
  if (isPlainObject(rawUsage)) {
    const prompt = typeof rawUsage.prompt_tokens === 'number' ? rawUsage.prompt_tokens : undefined;
    const completion =
      typeof rawUsage.completion_tokens === 'number' ? rawUsage.completion_tokens : undefined;
    const total = typeof rawUsage.total_tokens === 'number' ? rawUsage.total_tokens : undefined;
    if (prompt !== undefined && completion !== undefined) {
      return { prompt, completion, total: total ?? prompt + completion };
    }
  }
  const prompt = estimateMessagesTokens(messages);
  const completion = estimateTokens(toolCalls ? `${content}${JSON.stringify(toolCalls)}` : content);
  return { prompt, completion, total: prompt + completion };
}

const ANTHROPIC_VERSION = '2023-06-01';
const GEMINI_STRIP_SCHEMA_KEYS = new Set([
  '$schema',
  '$id',
  '$defs',
  'definitions',
  'additionalProperties',
  'const',
  'default',
  'strict',
  'examples',
]);

function stripTrailingV1(baseUrl: string): string {
  return baseUrl.replace(/\/+$/, '').replace(/\/v1$/i, '');
}

function resolveGeminiBaseUrl(baseUrl: string): string {
  const norm = baseUrl.replace(/\/+$/, '');
  return /\/v1(?:beta|alpha)?$/i.test(norm) ? norm : `${norm}/v1beta`;
}

function addHeaderSecrets(headers: Record<string, string> | undefined, add: (v: string) => void): void {
  if (!headers) return;
  for (const val of Object.values(headers)) {
    add(val);
    const bearerMatch = /^Bearer\s+(.+)$/i.exec(val.trim());
    if (bearerMatch?.[1]) add(bearerMatch[1]);
  }
}

function sanitizeGeminiSchema(schema: unknown): unknown {
  if (Array.isArray(schema)) return schema.map((item) => sanitizeGeminiSchema(item));
  if (!isPlainObject(schema)) return schema;
  const out: Record<string, unknown> = {};
  for (const [key, val] of Object.entries(schema)) {
    if (GEMINI_STRIP_SCHEMA_KEYS.has(key)) continue;
    if (key === 'properties' && isPlainObject(val)) {
      const props: Record<string, unknown> = {};
      for (const [propName, propSchema] of Object.entries(val)) {
        props[propName] = sanitizeGeminiSchema(propSchema);
      }
      out.properties = props;
      continue;
    }
    out[key] = sanitizeGeminiSchema(val);
  }
  return out;
}

function parseToolArgs(rawArgs: unknown): Record<string, unknown> {
  if (isPlainObject(rawArgs)) return rawArgs;
  if (typeof rawArgs === 'string') {
    try {
      const parsed: unknown = JSON.parse(rawArgs);
      if (isPlainObject(parsed)) return parsed;
    } catch (err) {
      return err instanceof SyntaxError ? {} : {};
    }
  }
  return {};
}

function extractOpenAiToolFn(
  tool: unknown,
): { name: string; description: string; parameters?: Record<string, unknown> } | null {
  if (!isPlainObject(tool)) return null;
  const fn = isPlainObject(tool.function) ? tool.function : undefined;
  if (!fn || typeof fn.name !== 'string' || !fn.name.trim()) return null;
  return {
    name: fn.name,
    description: typeof fn.description === 'string' ? fn.description : '',
    ...(isPlainObject(fn.parameters) ? { parameters: fn.parameters } : {}),
  };
}

function extractToolCallMeta(
  tc: unknown,
  idx: number,
): { id: string; name: string; args: Record<string, unknown> } | null {
  if (!isPlainObject(tc) || !isPlainObject(tc.function)) return null;
  const name = typeof tc.function.name === 'string' ? tc.function.name : '';
  if (!name) return null;
  const id = typeof tc.id === 'string' && tc.id.trim() ? tc.id : `call_${idx}_${name}`;
  return { id, name, args: parseToolArgs(tc.function.arguments) };
}

interface RequestOptions {
  temperature?: number;
  maxTokens?: number;
  tools?: unknown[];
  responseFormat?: unknown;
  effort?: EffortLevel;
  disableEffort?: boolean;
  stream?: boolean;
}

const ANTHROPIC_THINKING_BUDGET: Partial<Record<EffortLevel, number>> = {
  low: 2048,
  medium: 6000,
  high: 12000,
  max: 24000,
};

const GEMINI_THINKING_BUDGET: Record<EffortLevel, number> = {
  off: 0,
  low: 1024,
  medium: 4096,
  high: 8192,
  max: 16384,
};

const STREAM_FALLBACK_STATUSES = new Set([400, 404, 415, 501]);

function makeAbortError(signal?: AbortSignal): Error {
  if (signal?.reason instanceof Error && signal.reason.name === 'AbortError') return signal.reason;
  const err = new Error('Request aborted');
  err.name = 'AbortError';
  return err;
}

function isAbortError(err: unknown, signal?: AbortSignal): boolean {
  return Boolean(signal?.aborted) || (err instanceof Error && err.name === 'AbortError');
}

function combineSignals(
  userSignal: AbortSignal | undefined,
  timeoutMs: number,
): { signal: AbortSignal; cleanup: () => void } {
  if (!userSignal) {
    return { signal: AbortSignal.timeout(timeoutMs), cleanup: () => undefined };
  }
  if (typeof AbortSignal.any === 'function') {
    return {
      signal: AbortSignal.any([userSignal, AbortSignal.timeout(timeoutMs)]),
      cleanup: () => undefined,
    };
  }
  const controller = new AbortController();
  const onAbort = (): void => controller.abort(userSignal.reason ?? makeAbortError(userSignal));
  if (userSignal.aborted) {
    onAbort();
    return { signal: controller.signal, cleanup: () => undefined };
  }
  userSignal.addEventListener('abort', onAbort, { once: true });
  const timer = setTimeout(() => {
    const err = new Error(`Request timed out after ${timeoutMs}ms`);
    err.name = 'TimeoutError';
    controller.abort(err);
  }, timeoutMs);
  return {
    signal: controller.signal,
    cleanup: () => {
      clearTimeout(timer);
      userSignal.removeEventListener('abort', onAbort);
    },
  };
}

function isEffortUnsupported(protocol: ProviderProtocol, errText: string): boolean {
  if (protocol === 'anthropic') return /thinking|budget/i.test(errText);
  if (protocol === 'gemini') return /thinking|unknown/i.test(errText);
  return /reasoning|effort|unknown/i.test(errText);
}

function buildAnthropicBody(
  model: string,
  messages: ChatMessage[],
  opts: RequestOptions,
): Record<string, unknown> {
  const systemParts: string[] = [];
  const out: Array<{ role: 'user' | 'assistant'; content: string | unknown[] }> = [];

  const pushBlocks = (role: 'user' | 'assistant', blocks: unknown[]): void => {
    if (blocks.length === 0) return;
    const prev = out[out.length - 1];
    if (prev && prev.role === role) {
      const existing = Array.isArray(prev.content)
        ? prev.content
        : prev.content
          ? [{ type: 'text', text: prev.content }]
          : [];
      prev.content = [...existing, ...blocks];
    } else {
      out.push({ role, content: blocks });
    }
  };

  for (const msg of messages) {
    if (msg.role === 'system') {
      if (msg.content.trim()) systemParts.push(msg.content);
    } else if (msg.role === 'user') {
      const prev = out[out.length - 1];
      if (prev && prev.role === 'user') {
        pushBlocks('user', [{ type: 'text', text: msg.content }]);
      } else {
        out.push({ role: 'user', content: msg.content });
      }
    } else if (msg.role === 'tool') {
      pushBlocks('user', [
        { type: 'tool_result', tool_use_id: msg.tool_call_id ?? '', content: msg.content },
      ]);
    } else if (msg.role === 'assistant') {
      const blocks: unknown[] = [];
      if (msg.content) blocks.push({ type: 'text', text: msg.content });
      if (Array.isArray(msg.tool_calls)) {
        msg.tool_calls.forEach((tc, idx) => {
          const meta = extractToolCallMeta(tc, idx);
          if (meta) blocks.push({ type: 'tool_use', id: meta.id, name: meta.name, input: meta.args });
        });
      }
      if (blocks.length === 1 && !Array.isArray(msg.tool_calls) && msg.content) {
        const prev = out[out.length - 1];
        if (prev && prev.role === 'assistant') pushBlocks('assistant', blocks);
        else out.push({ role: 'assistant', content: msg.content });
      } else {
        pushBlocks('assistant', blocks);
      }
    }
  }

  const effortBudget =
    opts.effort && !opts.disableEffort ? ANTHROPIC_THINKING_BUDGET[opts.effort] : undefined;
  const maxTokens =
    effortBudget !== undefined
      ? Math.max(opts.maxTokens ?? 4096, effortBudget + 2048)
      : (opts.maxTokens ?? 4096);
  const body: Record<string, unknown> = {
    model,
    max_tokens: maxTokens,
    messages: out,
  };
  if (effortBudget !== undefined) {
    body.thinking = { type: 'enabled', budget_tokens: effortBudget };
  }
  if (opts.stream) body.stream = true;
  if (systemParts.length > 0) body.system = systemParts.join('\n\n');
  if (opts.temperature !== undefined) body.temperature = opts.temperature;
  if (opts.tools && opts.tools.length > 0) {
    const tools = opts.tools
      .map((t) => extractOpenAiToolFn(t))
      .filter((t): t is NonNullable<typeof t> => t !== null)
      .map((t) => ({
        name: t.name,
        description: t.description,
        input_schema: t.parameters ?? { type: 'object', properties: {} },
      }));
    if (tools.length > 0) body.tools = tools;
  }
  return body;
}

function buildGeminiBody(messages: ChatMessage[], opts: RequestOptions): Record<string, unknown> {
  const systemParts: string[] = [];
  const contents: Array<{ role: 'user' | 'model'; parts: unknown[] }> = [];
  const callNamesById = new Map<string, string>();

  const pushParts = (role: 'user' | 'model', parts: unknown[]): void => {
    if (parts.length === 0) return;
    const prev = contents[contents.length - 1];
    if (prev && prev.role === role) prev.parts.push(...parts);
    else contents.push({ role, parts: [...parts] });
  };

  for (const msg of messages) {
    if (msg.role === 'system') {
      if (msg.content.trim()) systemParts.push(msg.content);
    } else if (msg.role === 'user') {
      pushParts('user', [{ text: msg.content }]);
    } else if (msg.role === 'assistant') {
      const parts: unknown[] = [];
      if (msg.content) parts.push({ text: msg.content });
      if (Array.isArray(msg.tool_calls)) {
        msg.tool_calls.forEach((tc, idx) => {
          const meta = extractToolCallMeta(tc, idx);
          if (!meta) return;
          callNamesById.set(meta.id, meta.name);
          parts.push({ functionCall: { name: meta.name, args: meta.args } });
        });
      }
      pushParts('model', parts);
    } else if (msg.role === 'tool') {
      const fnName =
        msg.name ?? (msg.tool_call_id ? callNamesById.get(msg.tool_call_id) : undefined) ?? 'tool';
      pushParts('user', [{ functionResponse: { name: fnName, response: { content: msg.content } } }]);
    }
  }

  const body: Record<string, unknown> = { contents };
  if (systemParts.length > 0) {
    body.systemInstruction = { parts: [{ text: systemParts.join('\n\n') }] };
  }
  const generationConfig: Record<string, unknown> = {};
  if (opts.temperature !== undefined) generationConfig.temperature = opts.temperature;
  if (opts.maxTokens !== undefined) generationConfig.maxOutputTokens = opts.maxTokens;
  if (opts.effort !== undefined && !opts.disableEffort) {
    generationConfig.thinkingConfig = { thinkingBudget: GEMINI_THINKING_BUDGET[opts.effort] };
  }
  if (Object.keys(generationConfig).length > 0) body.generationConfig = generationConfig;

  if (opts.tools && opts.tools.length > 0) {
    const declarations = opts.tools
      .map((t) => extractOpenAiToolFn(t))
      .filter((t): t is NonNullable<typeof t> => t !== null)
      .map((t) => ({
        name: t.name,
        description: t.description,
        ...(t.parameters ? { parameters: sanitizeGeminiSchema(t.parameters) } : {}),
      }));
    if (declarations.length > 0) body.tools = [{ functionDeclarations: declarations }];
  }
  return body;
}

function buildProviderRequest(
  provider: ProviderConfig,
  messages: ChatMessage[],
  opts: RequestOptions,
): { url: string; headers: Record<string, string>; body: Record<string, unknown>; protocol: ProviderProtocol } {
  const protocol: ProviderProtocol = provider.protocol ?? 'openai';
  const apiKey = provider.apiKey.trim();

  if (protocol === 'anthropic') {
    return {
      protocol,
      url: `${stripTrailingV1(provider.baseUrl)}/v1/messages`,
      headers: {
        'Content-Type': 'application/json',
        ...(opts.stream ? { Accept: 'text/event-stream, application/json' } : {}),
        ...(apiKey.length > 0 ? { 'x-api-key': apiKey } : {}),
        'anthropic-version': ANTHROPIC_VERSION,
        ...provider.extraHeaders,
      },
      body: buildAnthropicBody(provider.model, messages, opts),
    };
  }

  if (protocol === 'gemini') {
    const cleanModel = provider.model.replace(/^models\//, '');
    const action = opts.stream ? 'streamGenerateContent?alt=sse' : 'generateContent';
    return {
      protocol,
      url: `${resolveGeminiBaseUrl(provider.baseUrl)}/models/${encodeURIComponent(cleanModel)}:${action}`,
      headers: {
        'Content-Type': 'application/json',
        ...(opts.stream ? { Accept: 'text/event-stream, application/json' } : {}),
        ...(apiKey.length > 0 ? { 'x-goog-api-key': apiKey } : {}),
        ...provider.extraHeaders,
      },
      body: buildGeminiBody(messages, opts),
    };
  }

  const body: Record<string, unknown> = { model: provider.model, messages };
  if (opts.temperature !== undefined) body.temperature = opts.temperature;
  if (opts.maxTokens !== undefined) body.max_tokens = opts.maxTokens;
  if (opts.tools !== undefined) body.tools = opts.tools;
  if (opts.responseFormat !== undefined) body.response_format = opts.responseFormat;
  if (opts.stream) body.stream = true;
  if (opts.effort && opts.effort !== 'off' && !opts.disableEffort) {
    body.reasoning_effort = opts.effort === 'max' ? 'high' : opts.effort;
  }
  return {
    protocol,
    url: `${provider.baseUrl}/chat/completions`,
    headers: {
      'Content-Type': 'application/json',
      ...(opts.stream ? { Accept: 'text/event-stream, application/json' } : {}),
      ...(apiKey.length > 0 ? { Authorization: `Bearer ${apiKey}` } : {}),
      ...provider.extraHeaders,
    },
    body,
  };
}

interface ParsedProviderResult {
  content: string;
  thinking?: string;
  toolCalls?: unknown[];
  usage: TokenUsage;
}

function parseProviderResponse(
  protocol: ProviderProtocol,
  json: unknown,
  messages: ChatMessage[],
): ParsedProviderResult {
  if (protocol === 'anthropic') {
    const blocks = isPlainObject(json) && Array.isArray(json.content) ? json.content : [];
    const textParts: string[] = [];
    const thinkingParts: string[] = [];
    const toolCalls: unknown[] = [];
    blocks.forEach((block, idx) => {
      if (!isPlainObject(block)) return;
      if (block.type === 'text' && typeof block.text === 'string') {
        textParts.push(block.text);
      } else if (block.type === 'thinking' && typeof block.thinking === 'string') {
        thinkingParts.push(block.thinking);
      } else if (block.type === 'tool_use') {
        const name = typeof block.name === 'string' ? block.name : '';
        toolCalls.push({
          id: typeof block.id === 'string' && block.id ? block.id : `ant_${idx}_${name}`,
          type: 'function',
          function: { name, arguments: JSON.stringify(block.input ?? {}) },
        });
      }
    });
    const content = textParts.join('');
    const thinking = thinkingParts.join('');
    const rawUsage = isPlainObject(json) && isPlainObject(json.usage) ? json.usage : undefined;
    const prompt = typeof rawUsage?.input_tokens === 'number' ? rawUsage.input_tokens : undefined;
    const completion =
      typeof rawUsage?.output_tokens === 'number' ? rawUsage.output_tokens : undefined;
    const usage =
      prompt !== undefined && completion !== undefined
        ? { prompt, completion, total: prompt + completion }
        : extractUsage(undefined, messages, content, toolCalls.length > 0 ? toolCalls : undefined);
    return {
      content,
      ...(thinking ? { thinking } : {}),
      ...(toolCalls.length > 0 ? { toolCalls } : {}),
      usage,
    };
  }

  if (protocol === 'gemini') {
    const candidates = isPlainObject(json) && Array.isArray(json.candidates) ? json.candidates : [];
    const first = isPlainObject(candidates[0]) ? candidates[0] : undefined;
    const contentObj = first && isPlainObject(first.content) ? first.content : undefined;
    const parts = contentObj && Array.isArray(contentObj.parts) ? contentObj.parts : [];
    const textParts: string[] = [];
    const thinkingParts: string[] = [];
    const toolCalls: unknown[] = [];
    parts.forEach((part, idx) => {
      if (!isPlainObject(part)) return;
      if (part.thought === true && typeof part.text === 'string') {
        thinkingParts.push(part.text);
      } else if (typeof part.text === 'string') {
        textParts.push(part.text);
      } else if (isPlainObject(part.functionCall)) {
        const name = typeof part.functionCall.name === 'string' ? part.functionCall.name : '';
        toolCalls.push({
          id: `gem_${idx}_${name}`,
          type: 'function',
          function: { name, arguments: JSON.stringify(part.functionCall.args ?? {}) },
        });
      }
    });
    const content = textParts.join('');
    const thinking = thinkingParts.join('');
    const meta =
      isPlainObject(json) && isPlainObject(json.usageMetadata) ? json.usageMetadata : undefined;
    const prompt = typeof meta?.promptTokenCount === 'number' ? meta.promptTokenCount : undefined;
    const completion =
      typeof meta?.candidatesTokenCount === 'number' ? meta.candidatesTokenCount : undefined;
    const total = typeof meta?.totalTokenCount === 'number' ? meta.totalTokenCount : undefined;
    const usage =
      prompt !== undefined && completion !== undefined
        ? { prompt, completion, total: total ?? prompt + completion }
        : extractUsage(undefined, messages, content, toolCalls.length > 0 ? toolCalls : undefined);
    return {
      content,
      ...(thinking ? { thinking } : {}),
      ...(toolCalls.length > 0 ? { toolCalls } : {}),
      usage,
    };
  }

  const choices = isPlainObject(json) && Array.isArray(json.choices) ? json.choices : [];
  const firstChoice = isPlainObject(choices[0]) ? choices[0] : undefined;
  const message =
    firstChoice && isPlainObject(firstChoice.message) ? firstChoice.message : undefined;
  const content = message ? extractMessageContent(message.content) : '';
  const thinking =
    message && typeof message.reasoning_content === 'string'
      ? message.reasoning_content
      : message && typeof message.reasoning === 'string'
        ? message.reasoning
        : '';
  const toolCalls = message && Array.isArray(message.tool_calls) ? message.tool_calls : undefined;
  const usage = extractUsage(
    isPlainObject(json) ? json.usage : undefined,
    messages,
    content,
    toolCalls,
  );
  return {
    content,
    ...(thinking ? { thinking } : {}),
    ...(toolCalls !== undefined ? { toolCalls } : {}),
    usage,
  };
}

async function consumeSseResponse(
  protocol: ProviderProtocol,
  res: Response,
  messages: ChatMessage[],
  onToken?: (chunk: string) => void,
  onThinking?: (chunk: string) => void,
): Promise<{ parsed: ParsedProviderResult; raw: unknown }> {
  const ct = res.headers.get('content-type') ?? '';
  if (!res.body || (ct.includes('application/json') && !ct.includes('text/event-stream'))) {
    const json: unknown = await res.json();
    const parsed = parseProviderResponse(protocol, json, messages);
    if (parsed.thinking) onThinking?.(parsed.thinking);
    if (parsed.content) onToken?.(parsed.content);
    return { parsed, raw: json };
  }

  const reader = res.body.getReader();
  const decoder = new TextDecoder();
  let buffer = '';
  let rawFallback = '';
  let sawDataLine = false;

  const contentParts: string[] = [];
  const thinkingParts: string[] = [];
  const openaiTools = new Map<number, { id: string; name: string; arguments: string }>();
  const anthropicTools = new Map<number, { id: string; name: string; arguments: string }>();
  const geminiTools: unknown[] = [];
  let promptTokens: number | undefined;
  let completionTokens: number | undefined;
  let totalTokens: number | undefined;
  let lastJson: unknown;

  const emitToken = (chunk: string): void => {
    if (!chunk) return;
    contentParts.push(chunk);
    onToken?.(chunk);
  };
  const emitThinking = (chunk: string): void => {
    if (!chunk) return;
    thinkingParts.push(chunk);
    onThinking?.(chunk);
  };

  const handleData = (raw: string): void => {
    const payload = raw.trim();
    if (!payload || payload === '[DONE]') return;
    let json: unknown;
    try {
      json = JSON.parse(payload);
    } catch (err) {
      if (err instanceof SyntaxError) return;
      throw err;
    }
    if (!isPlainObject(json)) return;
    lastJson = json;

    if (protocol === 'anthropic') {
      if (json.type === 'message_start' && isPlainObject(json.message) && isPlainObject(json.message.usage)) {
        const u = json.message.usage;
        if (typeof u.input_tokens === 'number') promptTokens = u.input_tokens;
        if (typeof u.output_tokens === 'number') completionTokens = u.output_tokens;
      } else if (json.type === 'content_block_start' && isPlainObject(json.content_block)) {
        const idx = typeof json.index === 'number' ? json.index : anthropicTools.size;
        const block = json.content_block;
        if (block.type === 'tool_use') {
          anthropicTools.set(idx, {
            id: typeof block.id === 'string' && block.id ? block.id : `ant_${idx}`,
            name: typeof block.name === 'string' ? block.name : '',
            arguments:
              isPlainObject(block.input) && Object.keys(block.input).length > 0
                ? JSON.stringify(block.input)
                : '',
          });
        } else if (block.type === 'thinking' && typeof block.thinking === 'string') {
          emitThinking(block.thinking);
        } else if (block.type === 'text' && typeof block.text === 'string') {
          emitToken(block.text);
        }
      } else if (json.type === 'content_block_delta' && isPlainObject(json.delta)) {
        const idx = typeof json.index === 'number' ? json.index : 0;
        const delta = json.delta;
        if (delta.type === 'text_delta' && typeof delta.text === 'string') {
          emitToken(delta.text);
        } else if (delta.type === 'thinking_delta' && typeof delta.thinking === 'string') {
          emitThinking(delta.thinking);
        } else if (delta.type === 'input_json_delta' && typeof delta.partial_json === 'string') {
          const entry = anthropicTools.get(idx);
          if (entry) entry.arguments += delta.partial_json;
        }
      } else if (json.type === 'message_delta' && isPlainObject(json.usage)) {
        const u = json.usage;
        if (typeof u.input_tokens === 'number') promptTokens = u.input_tokens;
        if (typeof u.output_tokens === 'number') completionTokens = u.output_tokens;
      }
      return;
    }

    if (protocol === 'gemini') {
      const candidates = Array.isArray(json.candidates) ? json.candidates : [];
      const first = isPlainObject(candidates[0]) ? candidates[0] : undefined;
      const contentObj = first && isPlainObject(first.content) ? first.content : undefined;
      const parts = contentObj && Array.isArray(contentObj.parts) ? contentObj.parts : [];
      for (const part of parts) {
        if (!isPlainObject(part)) continue;
        if (part.thought === true && typeof part.text === 'string') {
          emitThinking(part.text);
        } else if (typeof part.text === 'string') {
          emitToken(part.text);
        } else if (isPlainObject(part.functionCall)) {
          const name = typeof part.functionCall.name === 'string' ? part.functionCall.name : '';
          geminiTools.push({
            id: `gem_${geminiTools.length}_${name}`,
            type: 'function',
            function: { name, arguments: JSON.stringify(part.functionCall.args ?? {}) },
          });
        }
      }
      if (isPlainObject(json.usageMetadata)) {
        const meta = json.usageMetadata;
        if (typeof meta.promptTokenCount === 'number') promptTokens = meta.promptTokenCount;
        if (typeof meta.candidatesTokenCount === 'number') completionTokens = meta.candidatesTokenCount;
        if (typeof meta.totalTokenCount === 'number') totalTokens = meta.totalTokenCount;
      }
      return;
    }

    const choices = Array.isArray(json.choices) ? json.choices : [];
    const first = isPlainObject(choices[0]) ? choices[0] : undefined;
    const delta = first && isPlainObject(first.delta) ? first.delta : undefined;
    if (delta) {
      if (typeof delta.reasoning_content === 'string') emitThinking(delta.reasoning_content);
      else if (typeof delta.reasoning === 'string') emitThinking(delta.reasoning);
      if (typeof delta.content === 'string') emitToken(delta.content);
      if (Array.isArray(delta.tool_calls)) {
        for (const frag of delta.tool_calls) {
          if (!isPlainObject(frag)) continue;
          const idx = typeof frag.index === 'number' ? frag.index : 0;
          const existing = openaiTools.get(idx) ?? { id: '', name: '', arguments: '' };
          if (typeof frag.id === 'string' && frag.id) existing.id += frag.id;
          if (isPlainObject(frag.function)) {
            if (typeof frag.function.name === 'string') existing.name += frag.function.name;
            if (typeof frag.function.arguments === 'string') {
              existing.arguments += frag.function.arguments;
            }
          }
          openaiTools.set(idx, existing);
        }
      }
    }
    if (isPlainObject(json.usage)) {
      const u = json.usage;
      if (typeof u.prompt_tokens === 'number') promptTokens = u.prompt_tokens;
      if (typeof u.completion_tokens === 'number') completionTokens = u.completion_tokens;
      if (typeof u.total_tokens === 'number') totalTokens = u.total_tokens;
    }
  };

  const processLine = (line: string): void => {
    const trimmed = line.trimStart();
    if (trimmed.startsWith('data:')) {
      sawDataLine = true;
      handleData(trimmed.slice(5));
    }
  };

  try {
    for (;;) {
      const { value, done } = await reader.read();
      if (done) break;
      const text = decoder.decode(value, { stream: true });
      if (!sawDataLine) rawFallback += text;
      buffer += text;
      let nl: number;
      while ((nl = buffer.indexOf('\n')) !== -1) {
        const line = buffer.slice(0, nl);
        buffer = buffer.slice(nl + 1);
        processLine(line);
      }
    }
    const tail = decoder.decode();
    if (tail) {
      if (!sawDataLine) rawFallback += tail;
      buffer += tail;
    }
    if (buffer.trim()) processLine(buffer);
  } finally {
    reader.releaseLock();
  }

  if (!sawDataLine && rawFallback.trim().startsWith('{')) {
    const json: unknown = JSON.parse(rawFallback);
    const parsed = parseProviderResponse(protocol, json, messages);
    if (parsed.thinking) onThinking?.(parsed.thinking);
    if (parsed.content) onToken?.(parsed.content);
    return { parsed, raw: json };
  }

  const content = contentParts.join('');
  const thinking = thinkingParts.join('');
  const toolCalls: unknown[] =
    protocol === 'gemini'
      ? geminiTools
      : Array.from((protocol === 'anthropic' ? anthropicTools : openaiTools).entries())
          .sort(([a], [b]) => a - b)
          .map(([idx, entry]) => ({
            id: entry.id || `${protocol === 'anthropic' ? 'ant' : 'call'}_${idx}_${entry.name}`,
            type: 'function',
            function: { name: entry.name, arguments: entry.arguments || '{}' },
          }));

  const usage =
    promptTokens !== undefined && completionTokens !== undefined
      ? {
          prompt: promptTokens,
          completion: completionTokens,
          total: totalTokens ?? promptTokens + completionTokens,
        }
      : extractUsage(undefined, messages, content, toolCalls.length > 0 ? toolCalls : undefined);

  return {
    parsed: {
      content,
      ...(thinking ? { thinking } : {}),
      ...(toolCalls.length > 0 ? { toolCalls } : {}),
      usage,
    },
    raw: lastJson,
  };
}

export class ImmortalShield {
  private readonly providers: ProviderState[];
  private readonly secrets = new Set<string>();
  private readonly maxTokensBudget: number;
  private readonly maxCooldownWaitMs: number;
  private readonly maxFullCycles: number;
  private readonly baseBackoffMs: number;
  private readonly maxBackoffMs: number;
  private readonly requestTimeoutMs: number;
  private readonly fetchImpl: typeof fetch;
  private readonly sleepImpl: (ms: number) => Promise<void>;
  private readonly nowImpl: () => number;
  private readonly onEvent?: (event: ShieldEvent) => void;
  private activeProviderId?: string;

  constructor(options: ShieldOptions) {
    const enabled = options.providers
      .filter((p) => p.enabled !== false)
      .sort((a, b) => a.priority - b.priority);
    if (enabled.length === 0) {
      throw new Error('No enabled providers configured');
    }

    this.providers = enabled.map((config) => ({
      config: { ...config, baseUrl: normalizeBaseUrl(config.baseUrl) },
      cooldownUntil: 0,
      consecutiveErrors: 0,
    }));

    for (const p of this.providers) {
      this.addSecret(p.config.apiKey);
      addHeaderSecrets(p.config.extraHeaders, (v) => this.addSecret(v));
    }
    if (options.extraSecrets) {
      this.addSecrets(options.extraSecrets);
    }

    this.maxTokensBudget = options.maxTokensBudget ?? 6000;
    this.maxCooldownWaitMs = options.maxCooldownWaitMs ?? 120_000;
    this.maxFullCycles = options.maxFullCycles ?? 3;
    this.baseBackoffMs = options.baseBackoffMs ?? 1000;
    this.maxBackoffMs = options.maxBackoffMs ?? 30_000;
    this.requestTimeoutMs = options.requestTimeoutMs ?? 60_000;
    this.fetchImpl = options.fetchImpl ?? fetch;
    this.sleepImpl = options.sleepImpl ?? defaultSleep;
    this.nowImpl = options.nowImpl ?? (() => Date.now());
    this.onEvent = options.onEvent;
  }

  private addSecret(secret: string): void {
    const trimmed = secret.trim();
    if (trimmed.length > 0) this.secrets.add(trimmed);
  }

  private getSecrets(): string[] {
    return Array.from(this.secrets);
  }

  private emit(event: ShieldEvent): void {
    this.onEvent?.(event);
  }

  getActiveProviderId(): string | undefined {
    return this.activeProviderId;
  }

  getProviderStatuses(): Array<{
    id: string;
    model: string;
    priority: number;
    coolingDown: boolean;
    cooldownRemainingMs: number;
    consecutiveErrors: number;
    lastError?: string;
  }> {
    const now = this.nowImpl();
    return this.providers.map((p) => {
      const remaining = Math.max(0, p.cooldownUntil - now);
      return {
        id: p.config.id,
        model: p.config.model,
        priority: p.config.priority,
        coolingDown: remaining > 0,
        cooldownRemainingMs: remaining,
        consecutiveErrors: p.consecutiveErrors,
        ...(p.lastError !== undefined ? { lastError: p.lastError } : {}),
      };
    });
  }

  addSecrets(secrets: string[]): void {
    for (const secret of secrets) {
      this.addSecret(secret);
    }
  }

  private recordFailure(
    state: ProviderState,
    retryAfterMs: number,
    reason: string,
    nextProviderId?: string,
    status?: number,
  ): void {
    state.cooldownUntil = this.nowImpl() + retryAfterMs;
    state.lastError = reason;
    state.lastStatus = status;
    this.emit({
      type: 'fallback',
      fromProviderId: state.config.id,
      ...(nextProviderId !== undefined ? { toProviderId: nextProviderId } : {}),
      ...(status !== undefined ? { status } : {}),
      retryAfterMs,
      reason,
    });
  }

  async chat(req: ChatRequest): Promise<ChatResponse> {
    const compressed = compressMessages(req.messages, this.maxTokensBudget);
    if (compressed.compressedCount > 0) {
      this.emit({
        type: 'compressed',
        compressedCount: compressed.compressedCount,
        estimatedTokens: compressed.estimatedTokens,
      });
    }

    const secrets = this.getSecrets();
    const scrubbedMessages = scrubMessages(compressed.messages, secrets);
    const scrubbedTools =
      req.tools !== undefined ? (scrubValue(req.tools, secrets) as unknown[]) : undefined;

    const wantsStream = Boolean(req.onToken || req.onThinking);
    let fallbackCount = 0;
    let fullCycles = 0;

    for (;;) {
      if (req.signal?.aborted) throw makeAbortError(req.signal);
      const now = this.nowImpl();
      const available = this.providers.filter((p) => p.cooldownUntil <= now);

      if (available.length === 0) {
        const retryableProviders = this.providers.filter(
          (p) => p.lastStatus === undefined || !AUTH_OR_MODEL_STATUSES.has(p.lastStatus),
        );
        if (retryableProviders.length === 0) {
          const details = this.providers
            .map((p) => `${p.config.id}: ${p.lastError ?? `HTTP ${p.lastStatus}`}`)
            .join('; ');
          throw new Error(
            scrubSecrets(
              `All providers failed with non-retryable auth/model errors (${details})`,
              secrets,
            ),
          );
        }

        fullCycles += 1;
        if (fullCycles > this.maxFullCycles) {
          const details = this.providers
            .map((p) => `${p.config.id}: ${p.lastError ?? 'unavailable'}`)
            .join('; ');
          throw new Error(
            scrubSecrets(
              `All providers remained rate-limited or unavailable after ${this.maxFullCycles} cycles (${details})`,
              secrets,
            ),
          );
        }

        const minCooldownUntil = Math.min(...retryableProviders.map((p) => p.cooldownUntil));
        let remaining = Math.min(this.maxCooldownWaitMs, Math.max(0, minCooldownUntil - now));

        if (req.checkpoint) {
          req.checkpoint.status = 'paused';
          req.checkpoint.updatedAt = new Date(now).toISOString();
          await saveCheckpoint(req.checkpoint, req.vaultDir);
        }

        while (remaining > 0) {
          if (req.signal?.aborted) throw makeAbortError(req.signal);
          const sec = Math.ceil(remaining / 1000);
          this.emit({
            type: 'cooldown',
            waitMs: remaining,
            remainingSec: sec,
            message: `APIs cooling down — auto-resuming in ${sec}s, progress safe`,
          });
          const chunk = Math.min(1000, remaining);
          await this.sleepImpl(chunk);
          if (req.signal?.aborted) throw makeAbortError(req.signal);
          remaining -= chunk;
        }

        // Release earliest-expiring retryable provider(s) after capped wait or synthetic clock sleep.
        const postWaitNow = this.nowImpl();
        for (const p of retryableProviders) {
          if (p.cooldownUntil <= minCooldownUntil) {
            p.cooldownUntil = postWaitNow;
          }
        }
        continue;
      }

      for (let i = 0; i < available.length; i += 1) {
        if (req.signal?.aborted) throw makeAbortError(req.signal);
        const state = available[i]!;
        const nextProvider = available[i + 1];
        this.emit({
          type: 'attempt',
          providerId: state.config.id,
          model: state.config.model,
        });

        let disableEffort = false;
        let disableStream = !wantsStream;

        for (;;) {
          if (req.signal?.aborted) throw makeAbortError(req.signal);
          const built = buildProviderRequest(state.config, scrubbedMessages, {
            temperature: req.temperature,
            maxTokens: req.maxTokens,
            tools: scrubbedTools,
            responseFormat: req.responseFormat,
            effort: req.effort,
            disableEffort,
            stream: !disableStream,
          });
          const combined = combineSignals(req.signal, this.requestTimeoutMs);

          let res: Response;
          try {
            res = await this.fetchImpl(built.url, {
              method: 'POST',
              headers: built.headers,
              body: JSON.stringify(built.body),
              signal: combined.signal,
            });
          } catch (err) {
            combined.cleanup();
            if (isAbortError(err, req.signal)) throw makeAbortError(req.signal);
            state.consecutiveErrors += 1;
            const retryAfterMs = Math.min(
              this.maxBackoffMs,
              this.baseBackoffMs * 2 ** (state.consecutiveErrors - 1),
            );
            const reason = scrubSecrets(err instanceof Error ? err.message : String(err), secrets);
            fallbackCount += 1;
            this.recordFailure(state, retryAfterMs, reason, nextProvider?.config.id);
            break;
          }

          if (res.ok) {
            let parsed: ParsedProviderResult;
            let raw: unknown;
            try {
              if (!disableStream) {
                const streamed = await consumeSseResponse(
                  built.protocol,
                  res,
                  scrubbedMessages,
                  req.onToken,
                  req.onThinking,
                );
                parsed = streamed.parsed;
                raw = streamed.raw;
              } else {
                raw = await res.json();
                parsed = parseProviderResponse(built.protocol, raw, scrubbedMessages);
                if (wantsStream) {
                  if (parsed.thinking) req.onThinking?.(parsed.thinking);
                  if (parsed.content) req.onToken?.(parsed.content);
                }
              }
            } catch (err) {
              if (isAbortError(err, req.signal)) throw makeAbortError(req.signal);
              state.consecutiveErrors += 1;
              const retryAfterMs = Math.min(
                this.maxBackoffMs,
                this.baseBackoffMs * 2 ** (state.consecutiveErrors - 1),
              );
              const reason = scrubSecrets(
                err instanceof Error ? `Invalid JSON response: ${err.message}` : 'Invalid JSON response',
                secrets,
              );
              fallbackCount += 1;
              this.recordFailure(state, retryAfterMs, reason, nextProvider?.config.id, res.status);
              break;
            } finally {
              combined.cleanup();
            }

            state.consecutiveErrors = 0;
            state.cooldownUntil = 0;
            state.lastError = undefined;
            state.lastStatus = undefined;
            this.activeProviderId = state.config.id;

            if (req.checkpoint) {
              req.checkpoint.tokensUsed = {
                prompt: req.checkpoint.tokensUsed.prompt + parsed.usage.prompt,
                completion: req.checkpoint.tokensUsed.completion + parsed.usage.completion,
                total: req.checkpoint.tokensUsed.total + parsed.usage.total,
              };
              req.checkpoint.activeProviderId = state.config.id;
              req.checkpoint.updatedAt = new Date(this.nowImpl()).toISOString();
              if (req.checkpoint.status === 'paused') {
                req.checkpoint.status = 'running';
              }
              await saveCheckpoint(req.checkpoint, req.vaultDir);
            }

            this.emit({
              type: 'success',
              providerId: state.config.id,
              model: state.config.model,
              tokensUsed: parsed.usage,
            });

            return {
              content: parsed.content,
              ...(parsed.thinking ? { thinking: parsed.thinking } : {}),
              ...(parsed.toolCalls !== undefined ? { toolCalls: parsed.toolCalls } : {}),
              providerId: state.config.id,
              model: state.config.model,
              usage: parsed.usage,
              fallbackCount,
              raw,
            };
          }

          let rawError = '';
          try {
            rawError = await res.text().catch(() => '');
          } finally {
            combined.cleanup();
          }
          if (req.signal?.aborted) throw makeAbortError(req.signal);
          const scrubbedError = scrubSecrets(rawError, secrets).trim().slice(0, 300);
          const status = res.status;
          const reason = scrubbedError ? `HTTP ${status}: ${scrubbedError}` : `HTTP ${status}`;

          if (
            status === 400 &&
            req.effort !== undefined &&
            !disableEffort &&
            isEffortUnsupported(built.protocol, scrubbedError)
          ) {
            disableEffort = true;
            continue;
          }

          if (
            !disableStream &&
            STREAM_FALLBACK_STATUSES.has(status) &&
            /stream/i.test(scrubbedError)
          ) {
            disableStream = true;
            continue;
          }

          if (RETRYABLE_STATUSES.has(status)) {
            state.consecutiveErrors += 1;
            const headerWait = parseRetryAfterMs(res.headers.get('retry-after'), this.nowImpl());
            const retryAfterMs =
              headerWait ??
              Math.min(
                this.maxBackoffMs,
                this.baseBackoffMs * 2 ** (state.consecutiveErrors - 1),
              );
            fallbackCount += 1;
            this.recordFailure(state, retryAfterMs, reason, nextProvider?.config.id, status);
            break;
          }

          if (AUTH_OR_MODEL_STATUSES.has(status)) {
            state.consecutiveErrors += 1;
            fallbackCount += 1;
            this.recordFailure(
              state,
              this.maxCooldownWaitMs,
              reason,
              nextProvider?.config.id,
              status,
            );
            break;
          }

          throw new Error(
            scrubbedError
              ? `Request rejected (HTTP ${status}): ${scrubbedError}`
              : `Request rejected (HTTP ${status})`,
          );
        }
      }
    }
  }

  async pingProvider(
    provider: ProviderConfig,
  ): Promise<{ ok: boolean; latencyMs: number; error?: string; model: string }> {
    const start = this.nowImpl();
    const secretSet = new Set<string>(this.getSecrets());
    const addSecret = (v: string): void => {
      const trimmed = v.trim();
      if (trimmed.length > 0) secretSet.add(trimmed);
    };
    addSecret(provider.apiKey);
    addHeaderSecrets(provider.extraHeaders, addSecret);
    const secrets = Array.from(secretSet);

    try {
      const built = buildProviderRequest(
        { ...provider, baseUrl: normalizeBaseUrl(provider.baseUrl) },
        [{ role: 'user', content: 'ping' }],
        { maxTokens: 1 },
      );
      const res = await this.fetchImpl(built.url, {
        method: 'POST',
        headers: built.headers,
        body: JSON.stringify(built.body),
        signal: AbortSignal.timeout(this.requestTimeoutMs),
      });
      const latencyMs = Math.max(0, this.nowImpl() - start);
      if (!res.ok) {
        const rawError = await res.text().catch(() => '');
        const snippet = scrubSecrets(rawError, secrets).trim().slice(0, 200);
        return {
          ok: false,
          latencyMs,
          error: snippet ? `HTTP ${res.status}: ${snippet}` : `HTTP ${res.status}`,
          model: provider.model,
        };
      }
      return { ok: true, latencyMs, model: provider.model };
    } catch (err) {
      const latencyMs = Math.max(0, this.nowImpl() - start);
      return {
        ok: false,
        latencyMs,
        error: scrubSecrets(err instanceof Error ? err.message : String(err), secrets),
        model: provider.model,
      };
    }
  }
}
