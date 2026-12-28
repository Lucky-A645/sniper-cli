import {
  normalizeBaseUrl,
  saveCheckpoint,
  scrubMessages,
  scrubSecrets,
  type ChatMessage,
  type CheckpointState,
  type ProviderConfig,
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
}

export interface ChatResponse {
  content: string;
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
      return {
        prompt,
        completion,
        total: total ?? prompt + completion,
      };
    }
  }
  const prompt = estimateMessagesTokens(messages);
  const completion = estimateTokens(
    toolCalls ? `${content}${JSON.stringify(toolCalls)}` : content,
  );
  return { prompt, completion, total: prompt + completion };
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

    let fallbackCount = 0;
    let fullCycles = 0;

    for (;;) {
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
          const sec = Math.ceil(remaining / 1000);
          this.emit({
            type: 'cooldown',
            waitMs: remaining,
            remainingSec: sec,
            message: `APIs cooling down — auto-resuming in ${sec}s, progress safe`,
          });
          const chunk = Math.min(1000, remaining);
          await this.sleepImpl(chunk);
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
        const state = available[i]!;
        const nextProvider = available[i + 1];
        this.emit({
          type: 'attempt',
          providerId: state.config.id,
          model: state.config.model,
        });

        const body: Record<string, unknown> = {
          model: state.config.model,
          messages: scrubbedMessages,
        };
        if (req.temperature !== undefined) body.temperature = req.temperature;
        if (req.maxTokens !== undefined) body.max_tokens = req.maxTokens;
        if (scrubbedTools !== undefined) body.tools = scrubbedTools;
        if (req.responseFormat !== undefined) body.response_format = req.responseFormat;

        const apiKey = state.config.apiKey.trim();
        const headers: Record<string, string> = { 'Content-Type': 'application/json' };
        if (apiKey.length > 0) {
          headers.Authorization = `Bearer ${apiKey}`;
        }

        let res: Response;
        try {
          res = await this.fetchImpl(`${state.config.baseUrl}/chat/completions`, {
            method: 'POST',
            headers,
            body: JSON.stringify(body),
            signal: AbortSignal.timeout(this.requestTimeoutMs),
          });
        } catch (err) {
          state.consecutiveErrors += 1;
          const retryAfterMs = Math.min(
            this.maxBackoffMs,
            this.baseBackoffMs * 2 ** (state.consecutiveErrors - 1),
          );
          const reason = scrubSecrets(err instanceof Error ? err.message : String(err), secrets);
          fallbackCount += 1;
          this.recordFailure(state, retryAfterMs, reason, nextProvider?.config.id);
          continue;
        }

        if (res.ok) {
          let json: unknown;
          try {
            json = await res.json();
          } catch (err) {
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
            continue;
          }

          const choices = isPlainObject(json) && Array.isArray(json.choices) ? json.choices : [];
          const firstChoice = isPlainObject(choices[0]) ? choices[0] : undefined;
          const message =
            firstChoice && isPlainObject(firstChoice.message) ? firstChoice.message : undefined;
          const content = message ? extractMessageContent(message.content) : '';
          const toolCalls =
            message && Array.isArray(message.tool_calls) ? message.tool_calls : undefined;
          const usage = extractUsage(
            isPlainObject(json) ? json.usage : undefined,
            scrubbedMessages,
            content,
            toolCalls,
          );

          state.consecutiveErrors = 0;
          state.cooldownUntil = 0;
          state.lastError = undefined;
          state.lastStatus = undefined;
          this.activeProviderId = state.config.id;

          if (req.checkpoint) {
            req.checkpoint.tokensUsed = {
              prompt: req.checkpoint.tokensUsed.prompt + usage.prompt,
              completion: req.checkpoint.tokensUsed.completion + usage.completion,
              total: req.checkpoint.tokensUsed.total + usage.total,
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
            tokensUsed: usage,
          });

          return {
            content,
            ...(toolCalls !== undefined ? { toolCalls } : {}),
            providerId: state.config.id,
            model: state.config.model,
            usage,
            fallbackCount,
            raw: json,
          };
        }

        const rawError = await res.text().catch(() => '');
        const scrubbedError = scrubSecrets(rawError, secrets).trim().slice(0, 300);
        const status = res.status;
        const reason = scrubbedError ? `HTTP ${status}: ${scrubbedError}` : `HTTP ${status}`;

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
          continue;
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
          continue;
        }

        throw new Error(
          scrubbedError
            ? `Request rejected (HTTP ${status}): ${scrubbedError}`
            : `Request rejected (HTTP ${status})`,
        );
      }
    }
  }

  async pingProvider(
    provider: ProviderConfig,
  ): Promise<{ ok: boolean; latencyMs: number; error?: string; model: string }> {
    const start = this.nowImpl();
    const apiKey = provider.apiKey.trim();
    const secrets = [...this.getSecrets(), ...(apiKey ? [apiKey] : [])];

    try {
      const baseUrl = normalizeBaseUrl(provider.baseUrl);
      const headers: Record<string, string> = { 'Content-Type': 'application/json' };
      if (apiKey.length > 0) {
        headers.Authorization = `Bearer ${apiKey}`;
      }
      const res = await this.fetchImpl(`${baseUrl}/chat/completions`, {
        method: 'POST',
        headers,
        body: JSON.stringify({
          model: provider.model,
          messages: [{ role: 'user', content: 'ping' }],
          max_tokens: 1,
        }),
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
