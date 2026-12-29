import { homedir } from 'node:os';

export type UiTheme = 'sniper' | 'oled' | 'amber' | 'minimal';

export interface UiIO {
  ask: (prompt: string) => Promise<string>;
  print: (text: string) => void;
  isTTY?: boolean;
}

export interface SelectOption<T = string> {
  value: T;
  label: string;
  hint?: string;
  group?: string;
}

export type ToolEventKind =
  | 'read' | 'patch' | 'write_new' | 'run' | 'glob' | 'grep'
  | 'mcp' | 'done' | 'stage' | 'warn' | 'error' | 'info';

export interface WelcomeInfo {
  version: string;
  provider?: string;
  model?: string;
  protocol?: string;
  effort?: string;
  branch?: string;
  mode: string;
  cwd: string;
  width?: number;
  color?: boolean;
  theme?: UiTheme;
  mcpCount?: number;
  eyes?: 'open' | 'blink' | 'happy';
}

type BoxTone = 'default' | 'accent' | 'warn' | 'error' | 'ok';

const ANSI_RE = /\x1B\[[0-?]*[ -/]*[@-~]|\x1B\][^\x07]*(?:\x07|\x1B\\)|\x1B[@-Z\\-_]/g;
const ANSI_TOKEN_RE = /(\x1B\[[0-?]*[ -/]*[@-~]|\x1B\][^\x07]*(?:\x07|\x1B\\)|\x1B[@-Z\\-_])/g;
const SYNC_START = '\x1b[?2026h';
const SYNC_END = '\x1b[?2026l';
const SPINNER_FRAMES = ['◐', '◓', '◑', '◒'] as const;

const RESET = '\x1b[0m';
const BOLD = '\x1b[1m';
const DIM = '\x1b[2m';
const DIM_ITALIC = '\x1b[2;3m';
const INVERT = '\x1b[7m';
const WHITE_BOLD = '\x1b[1;97m';
const SILVER = '\x1b[37m';
const SILVER_BOLD = '\x1b[1;37m';
const GREY = '\x1b[90m';
const GREEN = '\x1b[32m';
const RED = '\x1b[31m';
const AMBER = '\x1b[33m';
const AMBER_BOLD = '\x1b[1;33m';
const CRIMSON_CORAL = '\x1b[38;5;203m';
const WARM_AMBER = '\x1b[38;5;214m';

const TOOL_META: Record<ToolEventKind, { glyph: string; label: string; tone: BoxTone }> = {
  read: { glyph: '●', label: 'Read', tone: 'default' },
  patch: { glyph: '●', label: 'Patch', tone: 'ok' },
  write_new: { glyph: '●', label: 'Write', tone: 'ok' },
  run: { glyph: '●', label: 'Run', tone: 'warn' },
  glob: { glyph: '●', label: 'Glob', tone: 'default' },
  grep: { glyph: '●', label: 'Grep', tone: 'default' },
  mcp: { glyph: '●', label: 'MCP', tone: 'accent' },
  done: { glyph: '●', label: 'Done', tone: 'ok' },
  stage: { glyph: '◆', label: 'Stage', tone: 'accent' },
  warn: { glyph: '●', label: 'Warn', tone: 'warn' },
  error: { glyph: '●', label: 'Error', tone: 'error' },
  info: { glyph: '●', label: 'Info', tone: 'default' },
};

const MASCOT_EYES: Record<'open' | 'blink' | 'happy', string> = {
  open: '● ●',
  blink: '─ ─',
  happy: '^ ^',
};

interface Palette {
  brand: string;
  body: string;
  border: string;
  muted: string;
  accent: string;
  mascot: string;
  eyes: string;
  ok: string;
  warn: string;
  error: string;
  active: string;
  minimal: boolean;
}

function getPalette(theme: UiTheme = 'sniper'): Palette {
  if (theme === 'oled') {
    return {
      brand: WHITE_BOLD,
      body: SILVER,
      border: GREY,
      muted: GREY,
      accent: WHITE_BOLD,
      mascot: WHITE_BOLD,
      eyes: SILVER,
      ok: GREEN,
      warn: AMBER,
      error: RED,
      active: INVERT,
      minimal: false,
    };
  }
  if (theme === 'amber') {
    return {
      brand: AMBER_BOLD,
      body: SILVER,
      border: AMBER,
      muted: GREY,
      accent: AMBER_BOLD,
      mascot: AMBER_BOLD,
      eyes: AMBER,
      ok: GREEN,
      warn: AMBER,
      error: RED,
      active: INVERT,
      minimal: false,
    };
  }
  if (theme === 'minimal') {
    return {
      brand: '',
      body: '',
      border: '',
      muted: '',
      accent: '',
      mascot: '',
      eyes: '',
      ok: '',
      warn: '',
      error: '',
      active: '',
      minimal: true,
    };
  }
  return {
    brand: WHITE_BOLD,
    body: SILVER,
    border: GREY,
    muted: GREY,
    accent: CRIMSON_CORAL,
    mascot: CRIMSON_CORAL,
    eyes: WARM_AMBER,
    ok: GREEN,
    warn: WARM_AMBER,
    error: RED,
    active: INVERT,
    minimal: false,
  };
}

function toneCode(pal: Palette, tone: BoxTone): string {
  if (tone === 'accent') return pal.accent;
  if (tone === 'ok') return pal.ok;
  if (tone === 'warn') return pal.warn;
  if (tone === 'error') return pal.error;
  return pal.border;
}

const paint = (text: string, code: string, color: boolean): string =>
  color && code ? `${code}${text}${RESET}` : text;

const formatElapsed = (ms: number): string => `${(Math.max(0, ms) / 1000).toFixed(1)}s`;

const formatTokens = (n: number): string =>
  n >= 1000 ? `${(n / 1000).toFixed(1)}k tok` : `${Math.max(0, Math.round(n))} tok`;

const formatCompactNum = (n: number): string => {
  if (n >= 1000) {
    const val = n / 1000;
    return Number.isInteger(val) ? `${val}k` : `${val.toFixed(1)}k`;
  }
  return String(Math.max(0, Math.round(n)));
};

const canUseRawTty = (io: UiIO): boolean =>
  io.isTTY === true && Boolean(process.stdin.isTTY) && typeof process.stdin.setRawMode === 'function';

function restoreStdin(wasRaw: boolean, encoding: BufferEncoding | null): void {
  try {
    process.stdin.setRawMode(wasRaw);
    if (encoding) process.stdin.setEncoding(encoding);
    process.stdin.pause();
  } catch (err) {
    void err;
  }
}

export function supportsColor(override?: boolean): boolean {
  if (override !== undefined) return override;
  const force = process.env.FORCE_COLOR;
  if (force !== undefined && force !== '' && force !== '0') return true;
  if (process.env.NO_COLOR !== undefined) return false;
  return Boolean(process.stdout.isTTY);
}

export function getTermWidth(override?: number): number {
  return Math.max(40, Math.floor(override ?? (process.stdout.columns || 80)));
}

export function getTermHeight(override?: number): number {
  return Math.max(14, Math.floor(override ?? (process.stdout.rows || 24)));
}

export function stripAnsi(text: string): string {
  return text.replace(ANSI_RE, '');
}

export function visibleLen(text: string): number {
  return Array.from(stripAnsi(text)).length;
}

export function truncateVisible(text: string, maxWidth: number): string {
  const limit = Math.max(0, Math.floor(maxWidth));
  if (limit === 0) return '';
  if (visibleLen(text) <= limit) return text;
  if (limit === 1) return '…';
  let out = '';
  let count = 0;
  let sawAnsi = false;
  const parts = text.split(ANSI_TOKEN_RE);
  for (let i = 0; i < parts.length; i++) {
    const part = parts[i]!;
    if (i % 2 === 1) { out += part; sawAnsi = true; continue; }
    for (const ch of Array.from(part)) {
      if (count >= limit - 1) return sawAnsi ? `${out}…${RESET}` : `${out}…`;
      out += ch;
      count++;
    }
  }
  return sawAnsi ? `${out}…${RESET}` : `${out}…`;
}

export function wrapVisible(text: string, maxWidth: number): string[] {
  const limit = Math.max(1, Math.floor(maxWidth));
  const result: string[] = [];
  for (const rawLine of text.split(/\r?\n/)) {
    const expanded = rawLine.replace(/\t/g, '  ');
    if (visibleLen(expanded) <= limit) { result.push(expanded); continue; }
    const tokens = expanded.split(ANSI_TOKEN_RE);
    let cur = '';
    let curLen = 0;
    let activeSgr = '';
    let wordBuf = '';
    let wordLen = 0;

    const flushLine = (): void => {
      result.push(activeSgr ? `${cur}${RESET}` : cur);
      cur = activeSgr;
      curLen = 0;
    };
    const flushWord = (): void => {
      if (wordLen === 0) { cur += wordBuf; wordBuf = ''; return; }
      if (curLen > 0 && curLen + wordLen > limit) { cur = cur.replace(/ +$/, ''); flushLine(); }
      if (wordLen > limit) {
        const wParts = wordBuf.split(ANSI_TOKEN_RE);
        for (let k = 0; k < wParts.length; k++) {
          const seg = wParts[k]!;
          if (k % 2 === 1) { cur += seg; activeSgr = seg === RESET ? '' : seg; continue; }
          for (const ch of Array.from(seg)) {
            if (curLen >= limit) flushLine();
            cur += ch;
            curLen++;
          }
        }
      } else {
        cur += wordBuf;
        curLen += wordLen;
      }
      wordBuf = '';
      wordLen = 0;
    };

    for (let i = 0; i < tokens.length; i++) {
      const tok = tokens[i]!;
      if (i % 2 === 1) { wordBuf += tok; activeSgr = tok === RESET ? '' : tok; continue; }
      for (const ch of Array.from(tok)) {
        if (ch === ' ') {
          flushWord();
          if (curLen === 0) continue;
          if (curLen + 1 > limit) flushLine();
          else { cur += ' '; curLen++; }
        } else { wordBuf += ch; wordLen++; }
      }
    }
    flushWord();
    if (curLen > 0 || result.length === 0) result.push(cur.replace(/ +$/, ''));
  }
  return result.length > 0 ? result : [''];
}

export function renderBox(
  title: string,
  lines: string[],
  opts?: { width?: number; color?: boolean; tone?: BoxTone; theme?: UiTheme },
): string {
  const width = getTermWidth(opts?.width);
  const theme = opts?.theme ?? 'sniper';
  const pal = getPalette(theme);
  const color = supportsColor(opts?.color) && !pal.minimal;
  if (pal.minimal) {
    const out: string[] = [];
    if (title.trim()) out.push(truncateVisible(title.trim(), width));
    for (const line of lines) out.push(...wrapVisible(line, width));
    return out.join('\n');
  }

  const bc = toneCode(pal, opts?.tone ?? 'default');
  const inner = Math.max(1, width - 4);
  const b = (s: string): string => paint(s, bc, color);
  const top = title.trim()
    ? (() => {
        const clean = truncateVisible(title.trim(), Math.max(1, width - 6));
        const fill = Math.max(1, width - 5 - visibleLen(clean));
        return `${b('╭─')} ${paint(clean, `${BOLD}${bc === GREY ? WHITE_BOLD : bc}`, color)} ${b(`${'─'.repeat(fill)}╮`)}`;
      })()
    : b(`╭${'─'.repeat(width - 2)}╮`);

  const body = lines.flatMap((line) =>
    wrapVisible(line, inner).map((w) => `${b('│')} ${w}${' '.repeat(Math.max(0, inner - visibleLen(w)))} ${b('│')}`),
  );
  return [top, ...body, b(`╰${'─'.repeat(width - 2)}╯`)].join('\n');
}

export function shortenCwd(cwd: string, maxLen: number): string {
  const limit = Math.floor(maxLen);
  if (limit <= 0) return '';
  const home = homedir();
  const display = home && (cwd === home || cwd.startsWith(`${home}/`) || cwd.startsWith(`${home}\\`))
    ? `~${cwd.slice(home.length)}` : cwd;
  if (visibleLen(display) <= limit) return display;
  if (limit === 1) return '…';
  const tail = Array.from(display).slice(-(limit - 1)).join('');
  const sep = tail.search(/[\\/]/);
  return sep > 0 && sep < tail.length - 1 ? `…${tail.slice(sep)}` : `…${tail}`;
}

export function renderHeroLines(info: WelcomeInfo): string[] {
  const width = getTermWidth(info.width);
  const theme = info.theme ?? 'sniper';
  const pal = getPalette(theme);
  const color = supportsColor(info.color) && !pal.minimal;
  const eyes = MASCOT_EYES[info.eyes ?? 'open'];

  const modelText = info.provider || info.model
    ? [info.provider, info.model].filter(Boolean).join(' / ')
    : '';
  const effortTag = info.effort ? ` [${info.effort}]` : '';
  const protoTag = info.protocol && info.protocol !== 'openai' ? ` [${info.protocol}]` : '';
  const line2Raw = modelText
    ? `${modelText}${protoTag}${effortTag}`
    : 'Not connected · type /connect';
  const branchTag = info.branch ? ` (${info.branch})` : '';
  const hasMcp = info.mcpCount !== undefined && info.mcpCount > 0;

  if (pal.minimal) {
    const line3Raw = hasMcp ? `API Mode · MCP: ${info.mcpCount}` : 'API Mode';
    const cwdShort = shortenCwd(info.cwd, Math.max(8, width - visibleLen(branchTag)));
    return [
      truncateVisible(`sniper-cli v${info.version}`, width),
      truncateVisible(line2Raw, width),
      truncateVisible(line3Raw, width),
      truncateVisible(`${cwdShort}${branchTag}`, width),
    ];
  }

  const rightWidth = Math.max(10, width - 9);
  const line1 = truncateVisible(
    `${paint('sniper-cli', pal.brand, color)} ${paint(`v${info.version}`, pal.muted, color)}`,
    rightWidth,
  );
  const line2 = truncateVisible(
    modelText
      ? `${paint(modelText, pal.body, color)}${paint(`${protoTag}${effortTag}`, pal.muted, color)}`
      : paint('Not connected · type /connect', pal.muted, color),
    rightWidth,
  );
  const modeMeta = hasMcp ? `API Mode · ${info.mcpCount} MCP` : 'API Mode';
  const line3 = truncateVisible(paint(modeMeta, pal.muted, color), rightWidth);
  const cwdShort = shortenCwd(info.cwd, Math.max(8, rightWidth - visibleLen(branchTag)));
  const line4 = truncateVisible(
    `${paint(cwdShort, pal.muted, color)}${paint(branchTag, pal.body, color)}`,
    rightWidth,
  );

  const mascot = [
    paint(' ▄▀▀▀▄ ', pal.mascot, color),
    `${paint('█ ', pal.mascot, color)}${paint(eyes, pal.eyes, color)}${paint(' █', pal.mascot, color)}`,
    paint('▀█▄▄▄█▀', pal.mascot, color),
    paint('  ▀ ▀  ', pal.mascot, color),
  ];

  return [
    truncateVisible(`${mascot[0] ?? ''}  ${line1}`, width),
    truncateVisible(`${mascot[1] ?? ''}  ${line2}`, width),
    truncateVisible(`${mascot[2] ?? ''}  ${line3}`, width),
    truncateVisible(`${mascot[3] ?? ''}  ${line4}`, width),
  ];
}

export function renderWelcomeCard(info: WelcomeInfo): string {
  return renderHeroLines({ ...info, theme: info.theme ?? 'sniper' }).join('\n');
}

export async function playBootReveal(
  info: WelcomeInfo,
  opts?: {
    stream?: { write: (s: string) => unknown; isTTY?: boolean };
    durationMs?: number;
    theme?: UiTheme;
    width?: number;
    color?: boolean;
  },
): Promise<void> {
  const theme = opts?.theme ?? info.theme ?? 'sniper';
  const stream = opts?.stream ?? process.stdout;
  const color = supportsColor(opts?.color ?? info.color);
  const width = getTermWidth(opts?.width ?? info.width);
  const baseInfo: WelcomeInfo = { ...info, width, color, theme };

  if (!stream.isTTY || theme === 'minimal' || !color) {
    stream.write(`${renderHeroLines({ ...baseInfo, eyes: 'open' }).join('\n')}\n`);
    return;
  }

  const total = Math.max(0, opts?.durationMs ?? 350);
  const wait = (ms: number): Promise<void> =>
    ms > 0 ? new Promise((resolve) => { setTimeout(resolve, ms); }) : Promise.resolve();

  const frameOpenLines = renderHeroLines({ ...baseInfo, eyes: 'open' });
  const frameBlinkLines = renderHeroLines({ ...baseInfo, eyes: 'blink' });
  const rows = frameOpenLines.length;

  stream.write(`${SYNC_START}${frameOpenLines.join('\n')}\n${SYNC_END}`);
  await wait(Math.round(total * 0.42));
  stream.write(`${SYNC_START}\x1b[${rows}A\r\x1b[2K${frameBlinkLines.join('\n\x1b[2K')}\n${SYNC_END}`);
  await wait(Math.round(total * 0.32));
  stream.write(`${SYNC_START}\x1b[${rows}A\r\x1b[2K${frameOpenLines.join('\n\x1b[2K')}\n${SYNC_END}`);
  await wait(Math.round(total * 0.26));
}

export function renderActivityPulse(info: {
  frame: number;
  text: string;
  elapsedMs: number;
  tokensUsed?: number;
  width?: number;
  color?: boolean;
  theme?: UiTheme;
}): string {
  const width = getTermWidth(info.width);
  const theme = info.theme ?? 'sniper';
  const pal = getPalette(theme);
  const color = supportsColor(info.color) && !pal.minimal;
  const idx = Math.abs(Math.floor(info.frame)) % SPINNER_FRAMES.length;
  const glyph = paint(SPINNER_FRAMES[idx] ?? '◐', pal.accent, color);
  const elapsed = formatElapsed(info.elapsedMs);
  const tok = info.tokensUsed !== undefined && info.tokensUsed > 0 ? ` · ${formatTokens(info.tokensUsed)}` : '';
  const suffixRaw = ` · ${elapsed}${tok}`;
  const suffix = paint(suffixRaw, pal.muted, color);
  const clean = info.text.replace(/\s+/g, ' ').trim();
  const textRoom = Math.max(1, width - 2 - visibleLen(suffixRaw));
  const body = paint(truncateVisible(clean, textRoom), pal.body, color);
  return truncateVisible(`${glyph} ${body}${suffix}`, width);
}

export function formatDockHintLine(info: {
  mode: string;
  effort?: string;
  connected: boolean;
  mcpCount?: number;
  width?: number;
  color?: boolean;
  theme?: UiTheme;
}): { topPill: string; bottomBar: string } {
  const width = getTermWidth(info.width);
  const theme = info.theme ?? 'sniper';
  const pal = getPalette(theme);
  const color = supportsColor(info.color) && !pal.minimal;

  const topRaw = info.connected
    ? `• ${info.effort ?? 'medium'} · /effort`
    : '• offline · /connect';
  const topPill = paint(truncateVisible(topRaw, width), pal.muted, color);

  const modeLeadRaw = `⏸ ${info.mode} mode on (shift+tab to cycle)`;
  const helpTailRaw = ' · /help';
  let modeColor = pal.muted;
  if (color) {
    if (theme === 'sniper') {
      if (info.mode === 'plan') modeColor = WARM_AMBER;
      else if (info.mode === 'orchestrator') modeColor = CRIMSON_CORAL;
      else modeColor = GREY;
    } else if (theme === 'oled') {
      modeColor = info.mode === 'plan' || info.mode === 'orchestrator' ? SILVER_BOLD : GREY;
    } else if (theme === 'amber') {
      modeColor = info.mode === 'plan' || info.mode === 'orchestrator' ? AMBER : GREY;
    }
  }

  const fullRaw = `${modeLeadRaw}${helpTailRaw}`;
  let bottomBar: string;
  if (!color) {
    bottomBar = truncateVisible(fullRaw, width);
  } else if (visibleLen(fullRaw) <= width) {
    bottomBar = `${paint(modeLeadRaw, modeColor, color)}${paint(helpTailRaw, pal.muted, color)}`;
  } else {
    bottomBar = paint(truncateVisible(fullRaw, width), modeColor, color);
  }

  return { topPill, bottomBar };
}

export function renderThinkingLine(
  text: string,
  opts?: { color?: boolean; theme?: UiTheme; width?: number },
): string {
  const width = getTermWidth(opts?.width);
  const theme = opts?.theme ?? 'sniper';
  const color = supportsColor(opts?.color) && theme !== 'minimal';
  const clean = text.replace(/\s+/g, ' ').trim();
  const body = truncateVisible(`💭 ${clean}`, Math.max(1, width - 1));
  return color ? `${DIM_ITALIC}${body}${RESET}` : body;
}

export function renderDoneBadge(info: {
  elapsedMs: number;
  tokensUsed: number;
  ok?: boolean;
  color?: boolean;
  theme?: UiTheme;
  width?: number;
}): string {
  const width = getTermWidth(info.width);
  const theme = info.theme ?? 'sniper';
  const pal = getPalette(theme);
  const color = supportsColor(info.color) && !pal.minimal;
  const ok = info.ok ?? true;
  const eyes = ok ? '^ ^' : '─ ─';
  const glyph = paint(ok ? '✓' : '×', ok ? pal.ok : pal.error, color);
  const label = ok ? 'Done' : 'Failed';
  const meta = `${formatElapsed(info.elapsedMs)} · ${formatTokens(info.tokensUsed)}`;
  const line = `${paint(eyes, pal.muted, color)}  ${glyph} ${paint(label, pal.body, color)} ${paint(`· ${meta}`, pal.muted, color)}`;
  return truncateVisible(line, width);
}

export function renderPromptDivider(width?: number, color?: boolean, theme: UiTheme = 'sniper'): string {
  const pal = getPalette(theme);
  return paint('─'.repeat(getTermWidth(width)), pal.border, supportsColor(color) && !pal.minimal);
}

export function renderPromptPrefix(color?: boolean, theme: UiTheme = 'sniper'): string {
  const pal = getPalette(theme);
  return paint('❯ ', pal.accent, supportsColor(color) && !pal.minimal);
}

export function renderFooterBar(info: {
  provider?: string;
  model?: string;
  protocol?: string;
  effort?: string;
  branch?: string;
  mode: string;
  tokensUsed: number;
  tokenBudget: number;
  backupCount: number;
  mcpCount?: number;
  width?: number;
  color?: boolean;
  theme?: UiTheme;
}): string {
  const theme = info.theme ?? 'sniper';
  const pal = getPalette(theme);
  const color = supportsColor(info.color) && !pal.minimal;
  const parts: string[] = [info.mode];
  if (info.effort) parts.push(info.effort);
  parts.push(`${formatCompactNum(info.tokensUsed)}/${formatCompactNum(info.tokenBudget)}t`);
  if (info.branch) parts.push(info.branch);
  if (info.backupCount > 0) parts.push(`undo:${info.backupCount}`);
  if (info.mcpCount !== undefined && info.mcpCount > 0) parts.push(`mcp:${info.mcpCount}`);
  parts.push('/help');
  return paint(truncateVisible(parts.join(' · '), getTermWidth(info.width)), pal.muted, color);
}

export function formatToolEvent(
  kind: ToolEventKind,
  title: string,
  detail?: string,
  opts?: { ok?: boolean; color?: boolean; width?: number; theme?: UiTheme },
): string {
  const width = getTermWidth(opts?.width);
  const pal = getPalette(opts?.theme ?? 'sniper');
  const color = supportsColor(opts?.color) && !pal.minimal;
  const meta = TOOL_META[kind];
  const header = `${paint(meta.glyph, toneCode(pal, meta.tone), color)} ${paint(meta.label, BOLD, color)} ${paint(title, pal.body, color)}`;
  const out = wrapVisible(header, width);
  if (detail && detail.trim()) {
    const badge = opts?.ok === undefined ? ''
      : `${paint(opts.ok ? '✓' : '×', opts.ok ? pal.ok : pal.error, color)} `;
    let first = true;
    for (const raw of detail.split(/\r?\n/)) {
      const lead = first ? 4 + visibleLen(badge) : 4;
      for (const w of wrapVisible(raw, Math.max(8, width - lead))) {
        out.push(first ? `  ${paint('⎿', pal.muted, color)} ${badge}${paint(w, pal.muted, color)}` : `    ${paint(w, pal.muted, color)}`);
        first = false;
      }
    }
  }
  return out.join('\n');
}

export function renderFirewallCard(info: {
  risk: string; command: string; reasons: string[];
  width?: number; color?: boolean; theme?: UiTheme;
}): string {
  const tone: BoxTone = info.risk === 'critical' || info.risk === 'high' ? 'error' : 'warn';
  return renderBox(`FIREWALL · ${info.risk.toUpperCase()}`, [`$ ${info.command}`, ...info.reasons.map((r) => `• ${r}`)], {
    width: info.width, color: info.color, tone, theme: info.theme,
  });
}

export function renderScorecardBox(
  lines: string[],
  ok: boolean,
  opts?: { width?: number; color?: boolean; theme?: UiTheme },
): string {
  return renderBox(ok ? 'SCORECARD · PASS' : 'SCORECARD · WARN', lines, {
    width: opts?.width, color: opts?.color, tone: ok ? 'ok' : 'warn', theme: opts?.theme,
  });
}

function filterOptions<T>(options: SelectOption<T>[], query: string): SelectOption<T>[] {
  const q = query.trim().toLowerCase();
  return q ? options.filter((o) => `${o.label} ${o.hint ?? ''} ${String(o.value)}`.toLowerCase().includes(q)) : options;
}

export function formatMenuLines<T>(
  prompt: string,
  options: SelectOption<T>[],
  state: { cursor: number; query?: string; pageSize?: number; scrollOffset?: number },
  opts?: { color?: boolean; width?: number; numbered?: boolean; theme?: UiTheme },
): string[] {
  const width = getTermWidth(opts?.width);
  const pal = getPalette(opts?.theme ?? 'sniper');
  const color = supportsColor(opts?.color) && !pal.minimal;
  const pageSize = Math.max(1, state.pageSize ?? 10);
  const lines = [truncateVisible(paint(prompt, pal.brand, color), width)];
  if (state.query !== undefined) lines.push(truncateVisible(`${paint('Filter:', pal.muted, color)} ${state.query}`, width));
  if (options.length === 0) return [...lines, paint('  (no matches)', pal.muted, color)];

  const start = Math.max(0, Math.min(state.scrollOffset ?? 0, Math.max(0, options.length - pageSize)));
  const slice = options.slice(start, start + pageSize);
  let lastGroup: string | undefined;
  for (let i = 0; i < slice.length; i++) {
    const opt = slice[i]!;
    const idx = start + i;
    if (opt.group && opt.group !== lastGroup) {
      lines.push(truncateVisible(paint(`  ${opt.group}`, `${DIM}${pal.body}`, color), width));
      lastGroup = opt.group;
    }
    const active = idx === state.cursor;
    if (opts?.numbered) {
      lines.push(truncateVisible(`${idx + 1}) ${opt.label}${opt.hint ? `  ${paint(opt.hint, pal.muted, color)}` : ''}`, width));
    } else if (active) {
      const raw = truncateVisible(`▸ ${opt.label}${opt.hint ? `  ${opt.hint}` : ''}`, width);
      lines.push(paint(`${raw}${' '.repeat(Math.max(0, width - visibleLen(raw)))}`, pal.active, color));
    } else {
      lines.push(truncateVisible(`  ${paint(opt.label, pal.body, color)}${opt.hint ? `  ${paint(opt.hint, pal.muted, color)}` : ''}`, width));
    }
  }
  if (options.length > pageSize) lines.push(paint(`  (${start + 1}-${start + slice.length} of ${options.length})`, pal.muted, color));
  return lines;
}

export async function selectMenu<T = string>(
  prompt: string,
  options: SelectOption<T>[],
  io: UiIO,
  opts?: { searchable?: boolean; pageSize?: number; defaultIndex?: number; color?: boolean; width?: number; theme?: UiTheme },
): Promise<T | null> {
  if (options.length === 0) return null;
  const theme = opts?.theme ?? 'sniper';
  const pal = getPalette(theme);
  const color = supportsColor(opts?.color) && !pal.minimal;
  const width = getTermWidth(opts?.width);
  const pageSize = Math.max(1, opts?.pageSize ?? 10);
  const defaultIdx = Math.max(0, Math.min(opts?.defaultIndex ?? 0, options.length - 1));

  if (!canUseRawTty(io)) {
    io.print(formatMenuLines(prompt, options, { cursor: defaultIdx, pageSize: options.length }, {
      color, width, numbered: true, theme,
    }).join('\n'));
    const ans = (await io.ask(renderPromptPrefix(color, theme))).trim();
    if (!ans) return options[defaultIdx]!.value;
    if (/^(?:q|cancel)$/i.test(ans)) return null;
    if (/^\d+$/.test(ans)) {
      const n = Number(ans);
      return n >= 1 && n <= options.length ? options[n - 1]!.value : null;
    }
    const lower = ans.toLowerCase();
    return options.find((o) => String(o.value).toLowerCase() === lower || o.label.toLowerCase() === lower)?.value ?? null;
  }

  const stdin = process.stdin;
  const searchable = Boolean(opts?.searchable);
  const wasRaw = Boolean(stdin.isRaw);
  const prevEncoding = stdin.readableEncoding;
  let query = '';
  let cursor = defaultIdx;
  let scrollOffset = 0;
  let drawn = 0;

  const draw = (): void => {
    const filtered = filterOptions(options, query);
    if (cursor >= filtered.length) cursor = Math.max(0, filtered.length - 1);
    if (cursor < scrollOffset) scrollOffset = cursor;
    if (cursor >= scrollOffset + pageSize) scrollOffset = cursor - pageSize + 1;
    const lines = formatMenuLines(prompt, filtered, {
      cursor, query: searchable ? query : undefined, pageSize, scrollOffset,
    }, { color, width, theme });
    lines.push(truncateVisible(paint(
      searchable ? '↑/↓ move · type filter · Enter ok · Esc cancel' : '↑/↓ j/k move · Enter ok · Esc cancel',
      pal.muted, color,
    ), width));
    const up = drawn > 0 ? `\x1b[${drawn}A\r` : '';
    const body = lines.map((l) => `\x1b[2K${l}`).join('\n');
    process.stdout.write(`${SYNC_START}${up}${body}\x1b[J\n${SYNC_END}`);
    drawn = lines.length;
  };

  return new Promise<T | null>((resolve) => {
    let settled = false;
    const finish = (value: T | null): void => {
      if (settled) return;
      settled = true;
      stdin.removeListener('data', onData);
      if (drawn > 0) process.stdout.write(`${SYNC_START}\x1b[${drawn}A\r\x1b[J${SYNC_END}`);
      restoreStdin(wasRaw, prevEncoding);
      resolve(value);
    };
    const onData = (chunk: string | Buffer): void => {
      const s = typeof chunk === 'string' ? chunk : chunk.toString('utf8');
      const filtered = filterOptions(options, query);
      if (s === '\x03' || s === '\x1b') { finish(null); return; }
      if (s === '\r' || s === '\n' || s === '\r\n') {
        if (filtered[cursor]) finish(filtered[cursor]!.value);
        else if (searchable && /^\d+$/.test(query.trim())) {
          const n = Number(query.trim());
          finish(n >= 1 && n <= options.length ? options[n - 1]!.value : null);
        } else finish(null);
        return;
      }
      if (s === '\x1b[A' || s === '\x1bOA' || s === '\x10' || (!searchable && s === 'k')) {
        if (filtered.length > 0) cursor = (cursor - 1 + filtered.length) % filtered.length;
      } else if (s === '\x1b[B' || s === '\x1bOB' || s === '\x0e' || (!searchable && s === 'j')) {
        if (filtered.length > 0) cursor = (cursor + 1) % filtered.length;
      } else if (searchable && (s === '\x7f' || s === '\b')) {
        query = query.slice(0, -1);
        cursor = 0;
      } else if (searchable && s.length > 0 && !s.startsWith('\x1b') && s.charCodeAt(0) >= 32 && s.charCodeAt(0) !== 127) {
        query += s;
        cursor = 0;
      } else if (!searchable && /^[1-9]$/.test(s) && Number(s) <= options.length) {
        cursor = Number(s) - 1;
      } else return;
      draw();
    };
    try {
      stdin.setEncoding('utf8');
      stdin.setRawMode(true);
      stdin.resume();
      draw();
      stdin.on('data', onData);
    } catch (err) {
      void err;
      finish(null);
    }
  });
}

export async function confirmToggle(
  prompt: string,
  io: UiIO,
  opts?: { defaultAllow?: boolean; color?: boolean; theme?: UiTheme },
): Promise<boolean> {
  const theme = opts?.theme ?? 'sniper';
  const pal = getPalette(theme);
  const color = supportsColor(opts?.color) && !pal.minimal;
  if (!canUseRawTty(io)) {
    const ans = (await io.ask(`${prompt} [Allow / Deny] (y/N): `)).trim().toLowerCase();
    return ans === 'y' || ans === 'yes' || ans === 'allow';
  }
  const stdin = process.stdin;
  const wasRaw = Boolean(stdin.isRaw);
  const prevEncoding = stdin.readableEncoding;
  let allow = Boolean(opts?.defaultAllow);
  const draw = (): void => {
    const yes = allow ? paint(' Allow ', pal.active, color) : paint(' Allow ', pal.muted, color);
    const no = !allow ? paint(' Deny ', pal.active, color) : paint(' Deny ', pal.muted, color);
    process.stdout.write(`${SYNC_START}\r\x1b[2K${prompt}  ${yes}  ${no}${SYNC_END}`);
  };
  return new Promise<boolean>((resolve) => {
    let settled = false;
    const finish = (ok: boolean): void => {
      if (settled) return;
      settled = true;
      stdin.removeListener('data', onData);
      process.stdout.write(`${SYNC_START}\r\x1b[2K${SYNC_END}`);
      restoreStdin(wasRaw, prevEncoding);
      resolve(ok);
    };
    const onData = (chunk: string | Buffer): void => {
      const s = typeof chunk === 'string' ? chunk : chunk.toString('utf8');
      if (s === '\x03' || s === '\x1b') finish(false);
      else if (s === '\r' || s === '\n' || s === '\r\n') finish(allow);
      else if (/^[yYaA]$/.test(s)) finish(true);
      else if (/^[nNdD]$/.test(s)) finish(false);
      else if (s === '\x1b[D' || s === '\x1b[C' || s === '\t' || s === 'h' || s === 'l') {
        allow = !allow;
        draw();
      }
    };
    try {
      stdin.setEncoding('utf8');
      stdin.setRawMode(true);
      stdin.resume();
      draw();
      stdin.on('data', onData);
    } catch (err) {
      void err;
      finish(false);
    }
  });
}

export class ActivitySpinner {
  private readonly stream: { write: (s: string) => unknown; isTTY?: boolean };
  private readonly color: boolean;
  private readonly pal: Palette;
  private readonly active: boolean;
  private readonly width: number;
  private timer: NodeJS.Timeout | undefined;
  private frame = 0;
  private text = '';
  private startedAt = 0;
  private tokens = 0;

  constructor(opts?: {
    stream?: { write: (s: string) => unknown; isTTY?: boolean };
    color?: boolean;
    enabled?: boolean;
    width?: number;
    theme?: UiTheme;
  }) {
    this.stream = opts?.stream ?? process.stderr;
    this.pal = getPalette(opts?.theme ?? 'sniper');
    this.color = supportsColor(opts?.color) && !this.pal.minimal;
    this.width = getTermWidth(opts?.width);
    this.active = opts?.enabled !== false && !this.pal.minimal && Boolean(this.stream.isTTY);
  }

  private render(): void {
    const glyph = paint(SPINNER_FRAMES[this.frame % SPINNER_FRAMES.length]!, this.pal.body, this.color);
    const elapsed = formatElapsed(Date.now() - this.startedAt);
    const tok = this.tokens > 0 ? ` · ${formatTokens(this.tokens)}` : '';
    const suffix = paint(` · ${elapsed}${tok}`, this.pal.muted, this.color);
    const textRoom = Math.max(1, this.width - 3 - visibleLen(suffix));
    const line = `${glyph} ${paint(truncateVisible(this.text, textRoom), this.pal.body, this.color)}${suffix}`;
    this.stream.write(`${SYNC_START}\r\x1b[2K${line}${SYNC_END}`);
    this.frame++;
  }

  start(text: string): void {
    this.text = text;
    if (!this.timer) this.startedAt = Date.now();
    if (!this.active) return;
    this.render();
    if (!this.timer) {
      this.timer = setInterval(() => this.render(), 100);
      this.timer.unref();
    }
  }

  update(text: string): void {
    this.text = text;
    if (this.active && this.timer) this.render();
  }

  setTokens(n: number): void {
    this.tokens = Math.max(0, Math.floor(n));
    if (this.active && this.timer) this.render();
  }

  succeed(text?: string): void {
    const msg = text ?? this.text;
    const elapsed = this.startedAt > 0 ? ` · ${formatElapsed(Date.now() - this.startedAt)}` : '';
    const tok = this.tokens > 0 ? ` · ${formatTokens(this.tokens)}` : '';
    this.stop();
    if (this.active) {
      const line = `${paint('✓', this.pal.ok, this.color)} ${truncateVisible(`${msg}${elapsed}${tok}`, this.width - 3)}`;
      this.stream.write(`${SYNC_START}${line}\n${SYNC_END}`);
    }
  }

  fail(text?: string): void {
    const msg = text ?? this.text;
    const elapsed = this.startedAt > 0 ? ` · ${formatElapsed(Date.now() - this.startedAt)}` : '';
    this.stop();
    if (this.active) {
      const line = `${paint('×', this.pal.error, this.color)} ${truncateVisible(`${msg}${elapsed}`, this.width - 3)}`;
      this.stream.write(`${SYNC_START}${line}\n${SYNC_END}`);
    }
  }

  stop(): void {
    if (this.timer) { clearInterval(this.timer); this.timer = undefined; }
    if (this.active) this.stream.write(`${SYNC_START}\r\x1b[2K${SYNC_END}`);
  }
}
