#!/usr/bin/env node
import { realpathSync } from 'node:fs';
import path from 'node:path';
import readline from 'node:readline/promises';
import { pathToFileURL } from 'node:url';
import type { FirewallAssessment } from './firewall.js';
import { routeMode, runAgentLoop } from './loop.js';
import { formatScorecard, runOrchestrator, type OrchestratorOptions, type OrchestratorScorecard } from './orchestrator.js';
import { McpManager, type McpClientOptions } from './mcp.js';
import { PatchError, listUndoHistory, undoLast } from './patcher.js';
import { PathSecurityError, smartRead, trimErrorLog } from './reader.js';
import { loadCustomCommands, type CustomCommand } from './search.js';
import { ImmortalShield, compressMessages, estimateMessagesTokens, type ShieldOptions } from './shield.js';
import {
  ActivitySpinner, confirmToggle, formatToolEvent, renderBox, renderFirewallCard,
  renderFooterBar, renderPromptDivider, renderPromptPrefix, renderScorecardBox,
  renderWelcomeCard, selectMenu, supportsColor, type SelectOption, type ToolEventKind,
} from './ui.js';
import {
  PRESET_PROVIDERS, clearCheckpoint, collectVaultSecrets, fetchModels, loadCheckpoint, loadConfig,
  loadEnvSecrets, normalizeBaseUrl, saveCheckpoint, saveConfig, scrubSecrets,
  type AgentMode, type ChatMessage, type CheckpointState, type McpServerConfig, type ProviderConfig,
  type ProviderProtocol, type SniperConfig,
} from './vault.js';

export interface CliIO { ask: (prompt: string) => Promise<string>; askSecret?: (prompt: string) => Promise<string>; print: (text: string) => void; error?: (text: string) => void; isTTY?: boolean; }
export interface CliDeps {
  vaultDir?: string; projectRoot?: string; fetchImpl?: typeof fetch;
  shieldFactory?: (opts: ShieldOptions) => ImmortalShield; runLoop?: typeof runAgentLoop; runOrchestratorFn?: typeof runOrchestrator;
  pipedInput?: string; mcpFactory?: (opts: McpClientOptions) => McpManager;
}
export interface SlashContext {
  config: SniperConfig; projectRoot: string; vaultDir?: string;
  io: CliIO; shield?: ImmortalShield; fetchImpl?: typeof fetch;
  sessionMessages?: ChatMessage[]; customCommands?: Map<string, CustomCommand>;
  mcp?: McpManager; mcpFactory?: (opts: McpClientOptions) => McpManager;
  runLoop?: typeof runAgentLoop; confirm?: (a: FirewallAssessment) => Promise<boolean>;
}
export interface SlashResult {
  handled: boolean; exit?: boolean; resumeCheckpoint?: CheckpointState;
  runPrompt?: string; planMode?: boolean; cleared?: boolean;
}

const VERSION = '0.2.1';
const VALID_MODES = new Set<AgentMode>(['fast', 'loop', 'orchestrator', 'auto']);
const VALID_PROTOCOLS = new Set<ProviderProtocol>(['openai', 'anthropic', 'gemini']);
const ALLOW_ANSWERS = new Set(['y', 'yes', 'allow']);
const MCP_NAME_RE = /^[a-zA-Z0-9_-]+$/;
const AT_MENTION_RE = /(^|\s)@([^\s"'`,;()[\]{}<>]+)/g;
const getSortedPresets = (): Array<(typeof PRESET_PROVIDERS)[number]> =>
  [...PRESET_PROVIDERS].sort((a, b) => a.name.localeCompare(b.name, 'en', { sensitivity: 'base' }));
const HELP_TEXT = [
  'sniper-cli — local, zero-account, zero-dependency coding CLI',
  'Flags:',
  '  --help, -h | --version, -v | --setup | --non-interactive',
  '  --mode <fast|loop|orchestrator|auto> | --task, --print, -p <text>',
  'Mentions: @path attaches smart-read file context (supports piped stdin)',
  'Slash commands:',
  '  /connect                              Pick a provider A-Z or custom endpoint',
  '  /mode [fast|loop|orchestrator|auto]   Set mode (orchestrator: 5-stage pipeline)',
  '  /plan <task>                          Read-only plan, then approve to run',
  '  /compact                              Compress older session turns',
  '  /clear                                Clear session messages & checkpoint',
  '  /undo                                 Undo the last file patch/create',
  '  /providers [add | remove <id>]        List, add, or remove providers',
  '  /mcp [list|add|remove|test] [name]    Manage MCP servers (keys masked)',
  '  /resume                               Resume saved checkpoint',
  '  /<custom> [args]                      Run .sniper/commands/<custom>.md',
  '  /help | /exit, /quit                  Show help or exit sniper-cli',
].join('\n');

const emitError = (io: CliIO, text: string): void => (io.error ? io.error(text) : io.print(text));
const showCard = (io: CliIO, title: string, lines: string[], tone: 'default' | 'accent' | 'warn' | 'error' | 'ok' = 'default', color?: boolean): void =>
  io.print(io.isTTY ? renderBox(title, lines, { tone, color: color ?? supportsColor() }) : lines.join('\n'));

function formatTokens(count: number): string {
  const safe = Math.max(0, Math.round(count));
  return safe < 1000 ? String(safe) : `${(safe / 1000).toFixed(1).replace(/\.0$/, '')}k`;
}

export function maskKey(key: string): string {
  const trimmed = key.trim();
  return trimmed.length === 0 ? '(none)' : `****${trimmed.slice(-4)}`;
}

export function formatStatusBar(info: {
  provider?: string; model?: string; mode: AgentMode;
  tokensUsed: number; tokenBudget: number; backupCount: number;
}): string {
  const target = info.provider && info.model ? `${info.provider}/${info.model}` : info.provider || info.model || 'none';
  return `[${target} | ${info.mode} | ${formatTokens(info.tokensUsed)}/${formatTokens(info.tokenBudget)} tok | undo:${info.backupCount}]`;
}

export function createFirewallConfirmer(io: CliIO, color?: boolean): (assessment: FirewallAssessment) => Promise<boolean> {
  return async (assessment) => {
    const reasons = assessment.reasons.length > 0 ? assessment.reasons : ['flagged command'];
    if (io.isTTY) {
      io.print(renderFirewallCard({ risk: assessment.risk, command: assessment.command, reasons, color: color ?? supportsColor() }));
      return confirmToggle('Allow this action?', io, { defaultAllow: false, color: color ?? supportsColor() });
    }
    io.print(`Firewall [${assessment.risk.toUpperCase()}]: ${reasons.join('; ')}`);
    io.print(`Command: ${assessment.command}`);
    const answer = (await io.ask('[Allow / Deny] (y/N): ')).trim().toLowerCase();
    return ALLOW_ANSWERS.has(answer);
  };
}

export async function expandAtMentions(
  prompt: string,
  projectRoot: string,
  extraSecrets?: string[],
): Promise<string> {
  const seen = new Set<string>();
  const targets: string[] = [];
  for (const m of prompt.matchAll(AT_MENTION_RE)) {
    const raw = (m[2] ?? '').replace(/[.,:;!?]+$/, '');
    if (raw && !seen.has(raw)) {
      seen.add(raw);
      targets.push(raw);
    }
  }
  if (targets.length === 0) return prompt;

  const blocks: string[] = [];
  for (const target of targets) {
    try {
      const read = await smartRead(projectRoot, target);
      if (read.mode === 'outline' && read.outline) {
        const syms = read.outline.symbols.slice(0, 25).map((s) => `  - ${s.kind} ${s.name}@${s.line}`).join('\n');
        const body = [`### @${read.path} (${read.totalLines}L outline)`, syms, read.hint ?? ''].filter(Boolean).join('\n');
        blocks.push(scrubSecrets(body, extraSecrets));
      } else {
        blocks.push(scrubSecrets(`### @${read.path} (${read.totalLines}L)\n${read.content ?? ''}`, extraSecrets));
      }
    } catch (err) {
      const label = err instanceof PathSecurityError ? 'blocked' : 'unavailable';
      const detail = scrubSecrets(err instanceof Error ? err.message : String(err), extraSecrets);
      blocks.push(`- @${target}: ${label} (${detail})`);
    }
  }
  return `${prompt}\n\n<attached_files>\n${blocks.join('\n\n')}\n</attached_files>`;
}

function makeUniqueId(baseId: string, existing: ProviderConfig[]): string {
  const used = new Set(existing.map((p) => p.id));
  if (!used.has(baseId)) return baseId;
  let n = 2;
  while (used.has(`${baseId}-${n}`)) n += 1;
  return `${baseId}-${n}`;
}

export async function runOnboarding(
  io: CliIO,
  opts?: {
    vaultDir?: string; projectRoot?: string; fetchImpl?: typeof fetch;
    shieldFactory?: (opts: ShieldOptions) => ImmortalShield; existingConfig?: SniperConfig;
  },
): Promise<SniperConfig> {
  const base = opts?.existingConfig;
  const providers: ProviderConfig[] = base ? base.providers.map((p) => ({ ...p })) : [];
  const makeShield = opts?.shieldFactory ?? ((sOpts: ShieldOptions) => new ImmortalShield(sOpts));

  const useColor = Boolean(io.isTTY && supportsColor());
  showCard(io, `sniper-cli v${VERSION} · provider setup`, ['Pick a cloud or local provider, or connect a custom endpoint.'], 'accent', useColor);

  for (;;) {
    const sortedPresets = getSortedPresets();
    let preset: (typeof PRESET_PROVIDERS)[number] | undefined;
    let protocol: ProviderProtocol = 'openai';

    if (io.isTTY) {
      const options: SelectOption<string>[] = [
        ...sortedPresets.map((p) => ({
          value: p.id,
          label: p.name,
          hint: p.protocol !== 'openai' ? p.protocol : p.requiresKey ? 'API key' : 'local',
        })),
        { value: '__custom__', label: 'Custom Provider', hint: 'OpenAI / Anthropic / Gemini' },
      ];
      const chosen = await selectMenu('Connect a provider (A-Z)', options, io, { searchable: true, pageSize: 12, color: useColor });
      if (!chosen) {
        if (providers.length > 0) break;
        throw new Error('Setup cancelled.');
      }
      if (chosen === '__custom__') {
        const pickedProto = await selectMenu<ProviderProtocol>(
          'Protocol',
          [
            { value: 'openai', label: 'OpenAI-compatible', hint: '/chat/completions' },
            { value: 'anthropic', label: 'Anthropic Messages', hint: '/v1/messages' },
            { value: 'gemini', label: 'Gemini API', hint: 'generateContent' },
          ],
          io,
          { color: useColor },
        );
        if (!pickedProto) { if (providers.length > 0) break; throw new Error('Setup cancelled.'); }
        protocol = pickedProto;
      } else {
        preset = sortedPresets.find((p) => p.id === chosen);
        protocol = preset?.protocol ?? 'openai';
      }
    } else {
      io.print('Choose a provider (A-Z):');
      sortedPresets.forEach((p, i) => io.print(`  ${i + 1}) ${p.name} (${p.requiresKey ? 'API key' : 'local'})`));
      io.print(`  ${sortedPresets.length + 1}) Custom Provider`);
      const choiceIdx = Number.parseInt((await io.ask(`Provider [1-${sortedPresets.length + 1}]: `)).trim(), 10) - 1;
      preset = sortedPresets[choiceIdx];
      if (preset) {
        protocol = preset.protocol;
      } else {
        const rawProto = ((await io.ask('Protocol [openai/anthropic/gemini] (openai): ')).trim() || 'openai').toLowerCase();
        protocol = VALID_PROTOCOLS.has(rawProto as ProviderProtocol) ? (rawProto as ProviderProtocol) : 'openai';
      }
    }

    const defaultUrl = preset?.baseUrl ?? '';
    const rawUrl = (await io.ask(defaultUrl ? `Base URL [${defaultUrl}]: ` : 'Base URL: ')).trim();

    let baseUrl: string;
    try {
      baseUrl = normalizeBaseUrl(rawUrl || defaultUrl);
    } catch (err) {
      emitError(io, err instanceof Error ? err.message : String(err));
      if (providers.length > 0) break;
      continue;
    }

    const keyPrompt = preset && !preset.requiresKey ? 'API key (optional, Enter to skip): ' : 'API key: ';
    const apiKey = (await (io.askSecret ?? io.ask)(keyPrompt)).trim();
    const secrets = apiKey ? [apiKey] : [];
    let model = '';
    try {
      const models = await fetchModels({ baseUrl, apiKey, protocol }, opts?.fetchImpl);
      if (models.length > 0) {
        if (io.isTTY) {
          const modelOpts: SelectOption<string>[] = [
            ...models.map((m) => ({ value: m, label: m })),
            { value: '__manual__', label: 'Enter model name manually' },
          ];
          const picked = await selectMenu(`Select model (${models.length} found)`, modelOpts, io, { searchable: true, pageSize: 12, color: useColor });
          if (picked && picked !== '__manual__') model = picked;
        } else {
          const shown = models.slice(0, 20);
          io.print(`Available models (${models.length} found${models.length > 20 ? ', showing first 20' : ''}):`);
          shown.forEach((m, i) => io.print(`  ${i + 1}) ${m}`));
          const pick = (await io.ask('Select model number or enter custom name: ')).trim();
          const pickIdx = Number.parseInt(pick, 10);
          model = /^\d+$/.test(pick) && pickIdx >= 1 && pickIdx <= shown.length ? (shown[pickIdx - 1] ?? '') : pick;
        }
      }
    } catch (err) {
      emitError(io, `Could not fetch models: ${scrubSecrets(err instanceof Error ? err.message : String(err), secrets)}`);
    }

    for (let tries = 0; !model && tries < 3; tries += 1) model = (await io.ask('Model name: ')).trim();
    if (!model) throw new Error('Model name is required.');

    const provider: ProviderConfig = {
      id: makeUniqueId(preset?.id ?? 'custom', providers),
      name: preset?.name ?? 'Custom',
      baseUrl, apiKey, model, protocol, priority: providers.length + 1, enabled: true,
    };

    try {
      const ping = await makeShield({ providers: [provider], fetchImpl: opts?.fetchImpl }).pingProvider(provider);
      if (ping.ok) io.print(`Ping ${provider.id}: OK (${ping.latencyMs}ms)`);
      else emitError(io, `Ping ${provider.id} failed: ${scrubSecrets(ping.error ?? 'unknown error', secrets)}`);
    } catch (err) {
      emitError(io, `Ping ${provider.id} failed: ${scrubSecrets(err instanceof Error ? err.message : String(err), secrets)}`);
    }

    providers.push(provider);
    const addMore = io.isTTY
      ? await confirmToggle('Add backup provider?', io, { defaultAllow: false, color: useColor })
      : ALLOW_ANSWERS.has((await io.ask('Add backup provider? (y/N): ')).trim().toLowerCase());
    if (!addMore) break;
  }

  const config: SniperConfig = {
    version: 1, mode: base?.mode ?? 'auto', maxRetries: base?.maxRetries ?? 3,
    maxTokensBudget: base?.maxTokensBudget ?? 6000,
    providers: providers.map((p, idx) => ({ ...p, priority: idx + 1 })),
    ...(base?.mcpServers ? { mcpServers: base.mcpServers } : {}),
  };
  await saveConfig(config, opts?.vaultDir, opts?.projectRoot);
  showCard(io, 'Setup complete', [`Saved ${config.providers.length} provider(s) outside project vault.`], 'ok', useColor);
  return config;
}

export async function handleSlashCommand(input: string, ctx: SlashContext): Promise<SlashResult> {
  const trimmed = input.trim();
  if (!trimmed.startsWith('/')) return { handled: false };
  const [rawCmd = '', arg1, arg2] = trimmed.split(/\s+/);
  const cmd = rawCmd.toLowerCase();

  const useColor = Boolean(ctx.io.isTTY && supportsColor());
  if (cmd === '/exit' || cmd === '/quit') return { handled: true, exit: true };
  if (cmd === '/help') { showCard(ctx.io, `sniper-cli v${VERSION} · help`, HELP_TEXT.split('\n'), 'accent', useColor); return { handled: true }; }
  if (cmd === '/mode') {
    if (!arg1) { showCard(ctx.io, 'Mode', [`Current mode: ${ctx.config.mode}`], 'default', useColor); return { handled: true }; }
    const next = arg1.toLowerCase() as AgentMode;
    if (!VALID_MODES.has(next)) {
      emitError(ctx.io, `Invalid mode "${arg1}". Use: fast | loop | orchestrator | auto.`);
      return { handled: true };
    }
    ctx.config.mode = next;
    await saveConfig(ctx.config, ctx.vaultDir, ctx.projectRoot);
    showCard(ctx.io, 'Mode', [`Mode updated to: ${next}`], 'ok', useColor);
    return { handled: true };
  }
  if (cmd === '/undo') {
    try {
      const res = await undoLast(ctx.projectRoot);
      ctx.io.print(`${res.restored === 'deleted' ? 'Deleted new file' : 'Restored'}: ${res.relPath} (${res.remainingBackups} backup(s) left)`);
    } catch (err) {
      if (err instanceof PatchError && err.code === 'NO_BACKUP') ctx.io.print('Nothing to undo.');
      else emitError(ctx.io, err instanceof Error ? err.message : String(err));
    }
    return { handled: true };
  }
  if (cmd === '/connect' || (cmd === '/providers' && arg1 === 'add')) {
    try {
      const updated = await runOnboarding(ctx.io, {
        vaultDir: ctx.vaultDir, projectRoot: ctx.projectRoot,
        fetchImpl: ctx.fetchImpl, existingConfig: ctx.config,
      });
      ctx.config.providers = updated.providers;
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      if (msg === 'Setup cancelled.') ctx.io.print('Connection cancelled.');
      else emitError(ctx.io, msg);
    }
    return { handled: true };
  }
  if (cmd === '/providers') {
    if (arg1 === 'remove') {
      if (!arg2) { emitError(ctx.io, 'Usage: /providers remove <id>'); return { handled: true }; }
      const kept = ctx.config.providers.filter((p) => p.id !== arg2).map((p, idx) => ({ ...p, priority: idx + 1 }));
      if (kept.length === ctx.config.providers.length) {
        emitError(ctx.io, `Provider "${arg2}" not found.`);
        return { handled: true };
      }
      ctx.config.providers = kept;
      await saveConfig(ctx.config, ctx.vaultDir, ctx.projectRoot);
      ctx.io.print(`Removed provider: ${arg2}`);
      return { handled: true };
    }
    if (ctx.config.providers.length === 0) {
      ctx.io.print('No provider connected — run /connect to pick one.');
      return { handled: true };
    }
    const statusMap = new Map((ctx.shield?.getProviderStatuses() ?? []).map((s) => [s.id, s]));
    const rows = [...ctx.config.providers].sort((a, b) => a.priority - b.priority).map((p) => {
      const st = statusMap.get(p.id);
      const health = st?.coolingDown ? `cooldown ${Math.ceil(st.cooldownRemainingMs / 1000)}s` : 'ready';
      const proto = p.protocol && p.protocol !== 'openai' ? ` | ${p.protocol}` : '';
      return `#${p.priority} ${p.id} | ${p.model}${proto} | key:${maskKey(p.apiKey)} | ${health}`;
    });
    showCard(ctx.io, 'Providers', rows, 'accent', useColor);
    return { handled: true };
  }
  if (cmd === '/resume') {
    try {
      const cp = await loadCheckpoint(ctx.projectRoot, ctx.vaultDir);
      if (!cp) { ctx.io.print('No saved checkpoint found.'); return { handled: true }; }
      ctx.io.print(`Found checkpoint ${cp.id} (${cp.status}, step ${cp.step}): ${cp.task}`);
      return { handled: true, resumeCheckpoint: cp };
    } catch (err) {
      emitError(ctx.io, err instanceof Error ? err.message : String(err));
      return { handled: true };
    }
  }

  if (cmd === '/plan') {
    const task = trimmed.slice(rawCmd.length).trim();
    if (!task) { emitError(ctx.io, 'Usage: /plan <task>'); return { handled: true, planMode: true }; }
    if (ctx.config.providers.length === 0 || !ctx.shield) {
      emitError(ctx.io, ctx.config.providers.length === 0 ? 'No provider connected — run /connect to pick one.' : 'No active provider session available.');
      return { handled: true, planMode: true };
    }
    const expanded = await expandAtMentions(task, ctx.projectRoot, collectVaultSecrets(ctx.config));
    const res = await (ctx.runLoop ?? runAgentLoop)({
      projectRoot: ctx.projectRoot, task: expanded, mode: 'loop', planOnly: true,
      shield: ctx.shield, maxRetries: ctx.config.maxRetries,
      confirm: ctx.confirm ?? createFirewallConfirmer(ctx.io, useColor),
      vaultDir: ctx.vaultDir, mcp: ctx.mcp,
      onEvent: ctx.io.isTTY ? undefined : (m) => ctx.io.print(m),
      onToolEvent: ctx.io.isTTY ? (kind, title, detail, ok) => ctx.io.print(formatToolEvent(kind, title, detail, { ok, color: useColor })) : undefined,
    });
    const planText = res.plan ?? res.summary;
    if (ctx.io.isTTY) showCard(ctx.io, 'Plan (read-only — no files edited)', planText.split('\n'), res.ok ? 'accent' : 'warn', useColor);
    else ctx.io.print(`Plan (read-only — no files edited):\n${planText}`);
    if (!res.ok) return { handled: true, planMode: true };
    const approved = ctx.io.isTTY
      ? await confirmToggle('Approve and execute this plan?', ctx.io, { defaultAllow: false, color: useColor })
      : ALLOW_ANSWERS.has((await ctx.io.ask('Approve and execute this plan? (y/N): ')).trim().toLowerCase());
    if (approved) return { handled: true, planMode: true, runPrompt: task };
    ctx.io.print('Plan not executed.');
    return { handled: true, planMode: true };
  }
  if (cmd === '/compact') {
    const cp = await loadCheckpoint(ctx.projectRoot, ctx.vaultDir).catch(() => null);
    const hasSession = Boolean(ctx.sessionMessages && ctx.sessionMessages.length > 0);
    const source = hasSession ? ctx.sessionMessages! : (cp?.messages ?? []);
    if (source.length === 0) { ctx.io.print('Nothing to compact.'); return { handled: true }; }
    const before = estimateMessagesTokens(source);
    const compacted = compressMessages(source, 0, 4);
    if (hasSession) ctx.sessionMessages!.splice(0, ctx.sessionMessages!.length, ...compacted.messages);
    if (cp) {
      cp.messages = compacted.messages;
      cp.updatedAt = new Date().toISOString();
      await saveCheckpoint(cp, ctx.vaultDir);
    }
    ctx.io.print(`Compacted ${compacted.compressedCount} turn(s): ~${formatTokens(before)} -> ~${formatTokens(compacted.estimatedTokens)} tok.`);
    return { handled: true };
  }
  if (cmd === '/clear') {
    if (ctx.sessionMessages) ctx.sessionMessages.length = 0;
    await clearCheckpoint(ctx.projectRoot, ctx.vaultDir);
    ctx.io.print('Cleared session messages and saved checkpoint.');
    return { handled: true, cleared: true };
  }
  if (cmd === '/mcp') {
    const sub = (arg1 ?? 'list').toLowerCase();
    const servers = ctx.config.mcpServers ?? {};
    if (sub === 'list') {
      const entries = Object.entries(servers);
      if (entries.length === 0) { ctx.io.print('No MCP servers configured. Run /mcp add.'); return { handled: true }; }
      const rows = entries.map(([name, cfg]) => {
        const target = cfg.transport === 'stdio' ? `${cfg.command ?? ''} ${(cfg.args ?? []).join(' ')}`.trim() : (cfg.url ?? '');
        const envKeys = Object.keys(cfg.env ?? {});
        const hdrKeys = Object.keys(cfg.headers ?? {});
        const keyInfo = [envKeys.length ? `env:[${envKeys.join(',')}]` : '', hdrKeys.length ? `headers:[${hdrKeys.join(',')}]` : ''].filter(Boolean).join(' ');
        return `${name} | ${cfg.transport} | ${target} | ${cfg.trusted ? 'trusted' : 'confirm'} | ${cfg.enabled === false ? 'disabled' : 'enabled'}${keyInfo ? ` | ${keyInfo}` : ''}`;
      });
      showCard(ctx.io, 'MCP Servers', rows, 'accent', useColor);
      return { handled: true };
    }
    if (sub === 'add') {
      const name = (await ctx.io.ask('Server name: ')).trim();
      if (!MCP_NAME_RE.test(name)) { emitError(ctx.io, 'Invalid server name (use letters, numbers, _, -).'); return { handled: true }; }
      const transportRaw = ((await ctx.io.ask('Transport [stdio/http] (stdio): ')).trim() || 'stdio').toLowerCase();
      if (transportRaw !== 'stdio' && transportRaw !== 'http') { emitError(ctx.io, 'Transport must be stdio or http.'); return { handled: true }; }
      let cfg: McpServerConfig;
      if (transportRaw === 'stdio') {
        const command = (await ctx.io.ask('Command: ')).trim();
        if (!command) { emitError(ctx.io, 'Command is required.'); return { handled: true }; }
        const rawArgs = (await ctx.io.ask('Args (comma or space separated, optional): ')).trim();
        const args = !rawArgs ? [] : rawArgs.includes(',') ? rawArgs.split(',').map((a) => a.trim()).filter(Boolean) : rawArgs.split(/\s+/);
        const trusted = ALLOW_ANSWERS.has((await ctx.io.ask('Trust server without confirmation? (y/N): ')).trim().toLowerCase());
        cfg = { transport: 'stdio', command, ...(args.length ? { args } : {}), trusted, enabled: true };
      } else {
        let url: string;
        try { url = normalizeBaseUrl(await ctx.io.ask('Server URL: ')); }
        catch (err) { emitError(ctx.io, err instanceof Error ? err.message : String(err)); return { handled: true }; }
        const rawAuth = (await (ctx.io.askSecret ?? ctx.io.ask)('Authorization header (optional, Enter to skip): ')).trim();
        const headers = rawAuth ? { Authorization: rawAuth.includes(' ') ? rawAuth : `Bearer ${rawAuth}` } : undefined;
        const trusted = ALLOW_ANSWERS.has((await ctx.io.ask('Trust server without confirmation? (y/N): ')).trim().toLowerCase());
        cfg = { transport: 'http', url, ...(headers ? { headers } : {}), trusted, enabled: true };
      }
      ctx.config.mcpServers = { ...servers, [name]: cfg };
      await saveConfig(ctx.config, ctx.vaultDir, ctx.projectRoot);
      ctx.io.print(`Saved MCP server "${name}" (${cfg.transport}).`);
      return { handled: true };
    }
    if (sub === 'remove') {
      if (!arg2) { emitError(ctx.io, 'Usage: /mcp remove <name>'); return { handled: true }; }
      if (!(arg2 in servers)) { emitError(ctx.io, `MCP server "${arg2}" not found.`); return { handled: true }; }
      const next = { ...servers };
      delete next[arg2];
      ctx.config.mcpServers = next;
      await saveConfig(ctx.config, ctx.vaultDir, ctx.projectRoot);
      ctx.io.print(`Removed MCP server: ${arg2}`);
      return { handled: true };
    }
    if (sub === 'test') {
      if (!arg2) { emitError(ctx.io, 'Usage: /mcp test <name>'); return { handled: true }; }
      if (!(arg2 in servers)) { emitError(ctx.io, `MCP server "${arg2}" not found.`); return { handled: true }; }
      const mgr = (ctx.mcpFactory ?? ((o) => new McpManager(o)))({ servers, extraSecrets: collectVaultSecrets(ctx.config) });
      try {
        const res = await mgr.testServer(arg2);
        if (res.ok) {
          const names = res.tools.map((t) => t.name).join(', ');
          ctx.io.print(`MCP ${arg2}: OK (${res.tools.length} tool(s)${names ? `: ${names}` : ''})`);
        } else {
          emitError(ctx.io, `MCP ${arg2} failed: ${scrubSecrets(res.error ?? 'unknown error', collectVaultSecrets(ctx.config))}`);
        }
      } finally {
        await mgr.closeAll();
      }
      return { handled: true };
    }
    emitError(ctx.io, 'Usage: /mcp [list | add | remove <name> | test <name>]');
    return { handled: true };
  }

  const commands = ctx.customCommands ?? await loadCustomCommands(ctx.projectRoot, {
    vaultDir: ctx.vaultDir, extraSecrets: collectVaultSecrets(ctx.config),
  });
  const custom = commands.get(cmd.slice(1)) ?? commands.get(rawCmd.slice(1));
  if (custom) {
    const rawArgs = trimmed.slice(rawCmd.length).trim();
    const hasPlaceholder = /\{\{\s*args\s*\}\}|\$ARGUMENTS/.test(custom.template);
    const expanded = hasPlaceholder
      ? custom.template.replace(/\{\{\s*args\s*\}\}|\$ARGUMENTS/g, () => rawArgs)
      : (rawArgs ? `${custom.template}\n\n${rawArgs}` : custom.template);
    return { handled: true, runPrompt: expanded };
  }

  ctx.io.print(`Unknown command "${cmd}". Type /help for available commands.`);
  return { handled: true };
}

interface ParsedArgs { help: boolean; version: boolean; setup: boolean; nonInteractive: boolean; mode?: AgentMode; task?: string; printMode?: boolean; error?: string; }

function parseArgs(argv: string[]): ParsedArgs {
  const out: ParsedArgs = { help: false, version: false, setup: false, nonInteractive: false };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i]!;
    if (arg === '--help' || arg === '-h') out.help = true;
    else if (arg === '--version' || arg === '-v') out.version = true;
    else if (arg === '--setup') out.setup = true;
    else if (arg === '--non-interactive') out.nonInteractive = true;
    else if (arg === '--mode') {
      const val = argv[++i]?.toLowerCase() as AgentMode | undefined;
      if (!val || !VALID_MODES.has(val)) { out.error = 'Invalid or missing --mode value (fast | loop | orchestrator | auto).'; return out; }
      out.mode = val;
    } else if (arg === '--task' || arg === '--print' || arg === '-p') {
      const val = argv[++i];
      if (!val?.trim()) { out.error = `Missing ${arg} value.`; return out; }
      out.task = val;
      if (arg !== '--task') out.printMode = true;
    } else { out.error = `Unknown argument: ${arg}`; return out; }
  }
  return out;
}

async function readPipedStdin(maxBytes = 256 * 1024): Promise<string> {
  if (process.stdin.readableEnded) return '';
  const chunks: Buffer[] = [];
  let total = 0;
  return new Promise<string>((resolve) => {
    const done = (): void => resolve(Buffer.concat(chunks).toString('utf8'));
    process.stdin.on('data', (chunk: Buffer | string) => {
      const buf = typeof chunk === 'string' ? Buffer.from(chunk, 'utf8') : chunk;
      const take = Math.min(buf.length, maxBytes - total);
      if (take > 0) { chunks.push(buf.subarray(0, take)); total += take; }
    });
    process.stdin.once('end', done);
    process.stdin.once('error', done);
    process.stdin.resume();
  });
}

const getBackupCount = async (root: string): Promise<number> => listUndoHistory(root).then((h) => h.length, () => 0);

function createDefaultIO(): { io: CliIO; close: () => void } {
  let rl: readline.Interface | undefined;
  const getRl = (): readline.Interface => (rl ??= readline.createInterface({ input: process.stdin, output: process.stdout }));
  const close = (): void => { rl?.close(); rl = undefined; };
  const ask = async (prompt: string): Promise<string> => getRl().question(prompt).catch(() => '/exit');

  const askSecret = async (prompt: string): Promise<string> => {
    if (!process.stdin.isTTY || !process.stdout.isTTY) return ask(prompt);
    rl?.pause();
    close(); // Prevent readline keypress listeners from echoing secret chars on resume.
    const { stdin, stdout } = process;
    const prevRaw = Boolean(stdin.isRaw);
    const prevEnc = stdin.readableEncoding;
    const chars: string[] = [];
    stdout.write(prompt);
    try {
      if (typeof stdin.setRawMode === 'function') stdin.setRawMode(true);
      stdin.setEncoding('utf8');
      stdin.resume();
      return await new Promise<string>((resolve, reject) => {
        const finish = (): void => { stdin.off('data', onData).off('end', onEnd).off('error', onErr); };
        const onEnd = (): void => { finish(); stdout.write('\n'); resolve(chars.join('')); };
        const onErr = (err: Error): void => { finish(); reject(err); };
        const onData = (chunk: string): void => {
          if (/^\u001b(?:\[[0-9;?]*[A-Za-z~]|O[A-Za-z])$/.test(chunk)) return;
          for (const ch of chunk) {
            if (ch === '\u0003') { finish(); stdout.write('\n'); reject(new Error('Interrupted')); return; }
            if (ch === '\r' || ch === '\n') { finish(); stdout.write('\n'); resolve(chars.join('')); return; }
            if (ch === '\u007f' || ch === '\b') { if (chars.length > 0) { chars.pop(); stdout.write('\b \b'); } }
            else if (ch >= ' ' && ch !== '\u007f') { chars.push(ch); stdout.write('*'); }
          }
        };
        stdin.on('data', onData).on('end', onEnd).on('error', onErr);
      });
    } finally {
      if (prevEnc) stdin.setEncoding(prevEnc);
      if (typeof stdin.setRawMode === 'function') stdin.setRawMode(prevRaw);
      stdin.pause();
    }
  };
  const isTTY = Boolean(process.stdin.isTTY && process.stdout.isTTY);
  return { io: { ask, askSecret, print: (text) => console.log(text), error: (text) => console.error(text), isTTY }, close };
}

export async function runCli(argv: string[], io?: CliIO, deps?: CliDeps): Promise<number> {
  const flags = parseArgs(argv);
  const projectRoot = path.resolve(deps?.projectRoot ?? process.cwd());
  const runLoopFn = deps?.runLoop ?? runAgentLoop;
  const runOrchFn = deps?.runOrchestratorFn ?? runOrchestrator;
  const makeShield = deps?.shieldFactory ?? ((sOpts: ShieldOptions) => new ImmortalShield(sOpts));
  const makeMcp = deps?.mcpFactory ?? ((mOpts: McpClientOptions) => new McpManager(mOpts));
  const defaultIO = io ? undefined : createDefaultIO();
  const activeIO: CliIO = io ?? defaultIO!.io;
  const isPipeSafe = Boolean(flags.printMode || flags.nonInteractive || !activeIO.isTTY);
  const useColor = Boolean(!isPipeSafe && supportsColor());
  const spinner = new ActivitySpinner({ enabled: Boolean(!isPipeSafe && !flags.printMode && process.stderr.isTTY) });
  const printSafe = (text: string): void => { spinner.stop(); activeIO.print(text); };
  const errSafe = (text: string): void => { spinner.stop(); emitError(activeIO, text); };
  let mcp: McpManager | undefined;

  try {
    if (flags.error) { emitError(activeIO, flags.error); return 1; }
    if (flags.help) { activeIO.print(HELP_TEXT); return 0; }
    if (flags.version) { activeIO.print(VERSION); return 0; }

    let config: SniperConfig;
    try {
      config = await loadConfig(deps?.vaultDir);
    } catch (err) {
      emitError(activeIO, err instanceof Error ? err.message : String(err));
      return 1;
    }

    if (flags.setup) {
      if (flags.nonInteractive) {
        emitError(activeIO, 'Cannot run --setup with --non-interactive.');
        return 1;
      }
      config = await runOnboarding(activeIO, {
        vaultDir: deps?.vaultDir, projectRoot, fetchImpl: deps?.fetchImpl, shieldFactory: deps?.shieldFactory,
      });
    }

    if (flags.mode) config.mode = flags.mode;
    const envSecrets = await loadEnvSecrets(projectRoot).catch(() => []);
    const allSecrets = (): string[] => [...envSecrets, ...collectVaultSecrets(config)];
    const buildShield = (): ImmortalShield => makeShield({
      providers: config.providers,
      extraSecrets: allSecrets(),
      maxTokensBudget: config.maxTokensBudget,
      fetchImpl: deps?.fetchImpl,
      onEvent: (event) => {
        if (event.type === 'attempt') {
          spinner.start(`Thinking (${event.providerId}/${event.model})...`);
        } else if (event.type === 'fallback') {
          printSafe(event.toProviderId
            ? `Fallback: ${event.fromProviderId} -> ${event.toProviderId} (${event.reason})`
            : `Provider ${event.fromProviderId} cooling down (${event.reason})`);
        } else if (event.type === 'cooldown') {
          if (!isPipeSafe && process.stderr.isTTY) spinner.update(event.message);
          else printSafe(event.message);
        } else if (event.type === 'compressed') {
          printSafe(`Token Diet: compressed ${event.compressedCount} earlier turns (~${formatTokens(event.estimatedTokens)} tok)`);
        } else if (event.type === 'success') {
          spinner.stop();
        }
      },
    });

    const baseConfirm = createFirewallConfirmer(activeIO, useColor);
    const confirm = async (assessment: FirewallAssessment): Promise<boolean> => { spinner.stop(); return baseConfirm(assessment); };
    const connectMcp = async (): Promise<void> => {
      await mcp?.closeAll();
      mcp = undefined;
      const servers = config.mcpServers ?? {};
      if (!Object.values(servers).some((s) => s.enabled !== false)) return;
      const mgr = makeMcp({
        servers, extraSecrets: allSecrets(), confirm,
        onWarning: (msg) => errSafe(msg),
      });
      try {
        await mgr.connectAll();
        mcp = mgr;
      } catch (err) {
        errSafe(`MCP startup warning: ${scrubSecrets(err instanceof Error ? err.message : String(err), allSecrets())}`);
        await mgr.closeAll();
      }
    };

    const rawPipe = deps?.pipedInput !== undefined
      ? deps.pipedInput
      : (!io && !process.stdin.isTTY && !flags.nonInteractive ? await readPipedStdin() : '');
    const pipeBlock = rawPipe.trim()
      ? (() => {
        const trimmed = trimErrorLog(rawPipe, { maxLines: 40, maxChars: 3000 });
        return scrubSecrets(`[Piped input: ${trimmed.summary}]\n${trimmed.snippet}\n\n`, allSecrets());
      })()
      : '';

    if (config.providers.length === 0 && (flags.nonInteractive || flags.printMode || flags.task || pipeBlock || (!io && !process.stdin.isTTY))) {
      emitError(activeIO, 'No providers configured. Run `sniper --setup` first.');
      return 1;
    }

    let shield: ImmortalShield | undefined = config.providers.length > 0 ? buildShield() : undefined;
    let totalTokens = 0;
    const sessionMessages: ChatMessage[] = [];
    const customCommands = await loadCustomCommands(projectRoot, { vaultDir: deps?.vaultDir, extraSecrets: allSecrets() });
    await connectMcp();

    const getActiveCfg = (): ProviderConfig | undefined => {
      const sorted = [...config.providers].sort((a, b) => a.priority - b.priority);
      const activeId = shield?.getActiveProviderId() ?? sorted[0]?.id;
      return config.providers.find((p) => p.id === activeId) ?? sorted[0];
    };
    const getMcpCount = (): number => Object.values(config.mcpServers ?? {}).filter((s) => s.enabled !== false).length;
    const isRepl = Boolean(!isPipeSafe && !flags.task && !pipeBlock);

    const buildFooter = async (): Promise<string> => {
      const activeCfg = getActiveCfg();
      const backupCount = await getBackupCount(projectRoot);
      return renderFooterBar({
        provider: activeCfg?.id, model: activeCfg?.model, protocol: activeCfg?.protocol,
        mode: config.mode, tokensUsed: totalTokens, tokenBudget: config.maxTokensBudget,
        backupCount, mcpCount: getMcpCount(), color: useColor,
      });
    };

    const printStatus = async (): Promise<void> => {
      const activeCfg = getActiveCfg();
      const backupCount = await getBackupCount(projectRoot);
      printSafe(isRepl
        ? await buildFooter()
        : formatStatusBar({
          provider: activeCfg?.id, model: activeCfg?.model, mode: config.mode,
          tokensUsed: totalTokens, tokenBudget: config.maxTokensBudget, backupCount,
        }));
    };

    const runTask = async (rawTask: string, checkpoint?: CheckpointState): Promise<boolean> => {
      if (config.providers.length === 0 || !shield) {
        errSafe('No provider connected — run /connect to pick one.');
        return false;
      }
      const secrets = allSecrets();
      const task = await expandAtMentions(rawTask, projectRoot, secrets);
      const effectiveMode = config.mode === 'auto' ? routeMode(rawTask).mode : config.mode;
      const onEvent = (msg: string): void => {
        if (isPipeSafe || (!/^(?:Step \d+|\[Stage \d+\])/.test(msg) && !msg.startsWith('=== sniper-cli Scorecard ('))) printSafe(msg);
      };
      const onToolEvent = isPipeSafe
        ? undefined
        : (kind: ToolEventKind, title: string, detail?: string, ok?: boolean): void => {
          printSafe(formatToolEvent(kind, title, detail, { ok, color: useColor }));
        };
      const onDiff = (diff: string): void => printSafe(diff);
      if (effectiveMode === 'orchestrator') {
        const orchOpts: OrchestratorOptions = {
          projectRoot, task, shield, maxRetries: config.maxRetries, confirm, checkpoint,
          vaultDir: deps?.vaultDir, onEvent, onToolEvent, onDiff, mcp, extraSecrets: secrets,
        };
        const card: OrchestratorScorecard = await runOrchFn(orchOpts);
        totalTokens += card.tokensUsed.total;
        sessionMessages.push({ role: 'user', content: task }, { role: 'assistant', content: card.summary });
        const plainCard = formatScorecard(card);
        printSafe(isPipeSafe ? plainCard : renderScorecardBox(plainCard.split('\n'), card.ok, { color: useColor }));
        if (!isRepl) await printStatus();
        return card.ok;
      }
      const res = await runLoopFn({
        projectRoot, task, mode: effectiveMode, shield, maxRetries: config.maxRetries,
        confirm, checkpoint, vaultDir: deps?.vaultDir, onEvent, onToolEvent, onDiff,
        color: useColor, mcp, extraSecrets: secrets,
      });
      totalTokens += res.tokensUsed.total;
      sessionMessages.splice(0, sessionMessages.length, ...res.checkpoint.messages);
      printSafe(res.summary);
      if (!isRepl) await printStatus();
      return res.ok;
    };

    if (isRepl) {
      const activeCfg = getActiveCfg();
      printSafe(renderWelcomeCard({
        version: VERSION, provider: activeCfg?.id, model: activeCfg?.model, protocol: activeCfg?.protocol,
        mode: config.mode, cwd: projectRoot, color: useColor, mcpCount: getMcpCount(),
      }));
    } else {
      await printStatus();
    }
    if (flags.task || pipeBlock) {
      const prompt = flags.task ? `${pipeBlock}${flags.task}` : `${pipeBlock}Analyze the piped input and provide or apply a fix.`;
      return (await runTask(prompt)) ? 0 : 1;
    }
    if (flags.nonInteractive) return 0;

    const slashCtx: SlashContext = {
      config, projectRoot, vaultDir: deps?.vaultDir, io: activeIO, shield,
      fetchImpl: deps?.fetchImpl, sessionMessages, customCommands,
      mcp, mcpFactory: deps?.mcpFactory, runLoop: runLoopFn, confirm,
    };
    for (;;) {
      let rawLine: string;
      if (isRepl) {
        const divider = renderPromptDivider(undefined, useColor);
        const prefix = renderPromptPrefix(useColor);
        const footer = await buildFooter();
        if (defaultIO && process.stdout.isTTY) {
          spinner.stop();
          process.stdout.write(`${divider}\n\n${divider}\n${footer}\x1b[2A\r`);
          rawLine = await activeIO.ask(prefix);
          process.stdout.write('\x1b[2K\n\x1b[2K\r');
        } else {
          printSafe(divider);
          rawLine = await activeIO.ask(prefix);
          printSafe(divider);
          printSafe(footer);
        }
      } else {
        rawLine = await activeIO.ask('sniper> ');
      }
      const line = rawLine.trim();
      if (!line) continue;
      if (line.startsWith('/')) {
        const res = await handleSlashCommand(line, slashCtx);
        if (res.exit) return 0;
        const lower = line.toLowerCase();
        if ((lower === '/connect' || lower.startsWith('/providers ')) && config.providers.length > 0) {
          shield = buildShield();
          slashCtx.shield = shield;
        } else if (config.providers.length === 0) {
          shield = undefined;
          slashCtx.shield = undefined;
        }
        if (lower.startsWith('/mcp add') || lower.startsWith('/mcp remove')) {
          if (config.providers.length > 0) {
            shield = buildShield();
            slashCtx.shield = shield;
          }
          await connectMcp();
          slashCtx.mcp = mcp;
        }
        if (res.resumeCheckpoint) await runTask(res.resumeCheckpoint.task, res.resumeCheckpoint);
        else if (res.runPrompt) await runTask(res.runPrompt);
        continue;
      }
      await runTask(line);
    }
  } finally {
    spinner.stop();
    await mcp?.closeAll();
    defaultIO?.close();
  }
}

const entryArg = process.argv[1];
if (entryArg) {
  let isMain = false;
  try { isMain = pathToFileURL(realpathSync(entryArg)).href === import.meta.url; }
  catch { isMain = pathToFileURL(path.resolve(entryArg)).href === import.meta.url; }
  if (isMain) {
    runCli(process.argv.slice(2)).then(
      (code) => { process.exitCode = code; },
      (err: unknown) => { console.error(err instanceof Error ? err.message : String(err)); process.exitCode = 1; },
    );
  }
}
