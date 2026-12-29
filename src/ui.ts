import { homedir } from 'node:os';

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

type BoxTone = 'default' | 'accent' | 'warn' | 'error' | 'ok';

const ANSI_RE = /\x1B\[[0-?]*[ -/]*[@-~]|\x1B\][^\x07]*(?:\x07|\x1B\\)|\x1B[@-Z\\-_]/g;
const ANSI_TOKEN_RE = /(\x1B\[[0-?]*[ -/]*[@-~]|\x1B\][^\x07]*(?:\x07|\x1B\\)|\x1B[@-Z\\-_])/g;
const SPINNER_FRAMES = ['⠋', '⠙', '⠹', '⠸', '⠼', '⠴', '⠦', '⠧', '⠇', '⠏'] as const;
const RESET = '\x1b[0m';
const BOLD = '\x1b[1m';
const DIM = '\x1b[2m';
const TONE: Record<BoxTone, string> = {
  default: '\x1b[90m', accent: '\x1b[36m', warn: '\x1b[33m', error: '\x1b[31m', ok: '\x1b[32m',
};
const TOOL_META: Record<ToolEventKind, { glyph: string; label: string; tone: BoxTone }> = {
  read: { glyph: '●', label: 'Read', tone: 'accent' },
  patch: { glyph: '●', label: 'Patch', tone: 'ok' },
  write_new: { glyph: '●', label: 'Write', tone: 'ok' },
  run: { glyph: '●', label: 'Run', tone: 'warn' },
  glob: { glyph: '●', label: 'Glob', tone: 'accent' },
  grep: { glyph: '●', label: 'Grep', tone: 'accent' },
  mcp: { glyph: '●', label: 'MCP', tone: 'accent' },
  done: { glyph: '●', label: 'Done', tone: 'ok' },
  stage: { glyph: '◆', label: 'Stage', tone: 'accent' },
  warn: { glyph: '●', label: 'Warn', tone: 'warn' },
  error: { glyph: '●', label: 'Error', tone: 'error' },
  info: { glyph: '●', label: 'Info', tone: 'default' },
};

const paint = (text: string, code: string, color: boolean): string =>
  color ? `${code}${text}${RESET}` : text;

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
  opts?: { width?: number; color?: boolean; tone?: BoxTone },
): string {
  const width = getTermWidth(opts?.width);
  const color = supportsColor(opts?.color);
  const bc = TONE[opts?.tone ?? 'default'];
  const inner = Math.max(1, width - 4);
  const b = (s: string): string => paint(s, bc, color);

  const top = title.trim()
    ? (() => {
        const clean = truncateVisible(title.trim(), Math.max(1, width - 6));
        const fill = Math.max(1, width - 5 - visibleLen(clean));
        return `${b('╭─')} ${paint(clean, `${BOLD}${bc}`, color)} ${b(`${'─'.repeat(fill)}╮`)}`;
      })()
    : b(`╭${'─'.repeat(width - 2)}╮`);

  const body = lines.flatMap((line) =>
    wrapVisible(line, inner).map((w) => `${b('│')} ${w}${' '.repeat(Math.max(0, inner - visibleLen(w)))} ${b('│')}`),
  );
  return [top, ...body, b(`╰${'─'.repeat(width - 2)}╯`)].join('\n');
}

function shortenCwd(cwd: string, maxLen: number): string {
  const home = homedir();
  const display = home && (cwd === home || cwd.startsWith(`${home}/`) || cwd.startsWith(`${home}\\`))
    ? `~${cwd.slice(home.length)}` : cwd;
  if (visibleLen(display) <= maxLen) return display;
  const tail = display.slice(-Math.max(1, maxLen - 1));
  const sep = tail.search(/[\\/]/);
  return sep > 0 && sep < tail.length - 1 ? `…${tail.slice(sep)}` : `…${tail}`;
}

export function renderWelcomeCard(info: {
  version: string; provider?: string; model?: string; protocol?: string;
  mode: string; cwd: string; width?: number; color?: boolean; mcpCount?: number;
}): string {
  const width = getTermWidth(info.width);
  const color = supportsColor(info.color);
  const inner = Math.max(1, width - 4);
  const a = TONE.accent;
  const model = [info.provider, info.model].filter(Boolean).join(' / ') || 'no provider configured';
  const proto = info.protocol && info.protocol !== 'openai' ? ` [${info.protocol}]` : '';
  const mcp = info.mcpCount !== undefined && info.mcpCount > 0 ? ` • mcp:${info.mcpCount}` : '';
  return renderBox('', [
    paint('┏━┓┏┓╻╻┏━┓┏━╸┏━┓', `${BOLD}${a}`, color),
    `${paint('┗━┓┃┗┫┃┣━┛┣╸ ┣┳┛', `${BOLD}${a}`, color)}  ${paint(`v${info.version}`, DIM, color)}`,
    paint('┗━┛╹ ╹╹╹  ┗━╸╹┗╸', `${BOLD}${a}`, color),
    '',
    truncateVisible(`${paint('model', DIM, color)}  ${model}${paint(proto, a, color)}`, inner),
    truncateVisible(`${paint('mode ', DIM, color)}  ${info.mode}${paint(mcp, DIM, color)}`, inner),
    truncateVisible(`${paint('dir  ', DIM, color)}  ${shortenCwd(info.cwd, Math.max(10, inner - 7))}`, inner),
    paint('/plan  /mcp  /providers  /help', DIM, color),
  ], { width, color, tone: 'accent' });
}

export function renderPromptDivider(width?: number, color?: boolean): string {
  return paint('─'.repeat(getTermWidth(width)), TONE.default, supportsColor(color));
}

export function renderPromptPrefix(color?: boolean): string {
  return paint('❯ ', `${BOLD}${TONE.accent}`, supportsColor(color));
}

export function renderFooterBar(info: {
  provider?: string; model?: string; protocol?: string; mode: string;
  tokensUsed: number; tokenBudget: number; backupCount: number;
  mcpCount?: number; width?: number; color?: boolean;
}): string {
  const model = [info.provider, info.model].filter(Boolean).join('/') || 'none';
  const proto = info.protocol && info.protocol !== 'openai' ? `:${info.protocol}` : '';
  const parts = [`${model}${proto}`, info.mode, `${info.tokensUsed}/${info.tokenBudget}t`, `undo:${info.backupCount}`];
  if (info.mcpCount !== undefined) parts.push(`mcp:${info.mcpCount}`);
  return paint(truncateVisible(parts.join(' • '), getTermWidth(info.width)), DIM, supportsColor(info.color));
}

export function formatToolEvent(
  kind: ToolEventKind,
  title: string,
  detail?: string,
  opts?: { ok?: boolean; color?: boolean; width?: number },
): string {
  const width = getTermWidth(opts?.width);
  const color = supportsColor(opts?.color);
  const meta = TOOL_META[kind];
  const out = wrapVisible(`${paint(meta.glyph, TONE[meta.tone], color)} ${paint(meta.label, BOLD, color)} ${title}`, width);
  if (detail && detail.trim()) {
    const badge = opts?.ok === undefined ? ''
      : `${paint(opts.ok ? '✓' : '✗', opts.ok ? TONE.ok : TONE.error, color)} `;
    let first = true;
    for (const raw of detail.split(/\r?\n/)) {
      const lead = first ? 4 + visibleLen(badge) : 4;
      for (const w of wrapVisible(raw, Math.max(8, width - lead))) {
        out.push(first ? `  ${paint('⎿', TONE.default, color)} ${badge}${w}` : `    ${w}`);
        first = false;
      }
    }
  }
  return out.join('\n');
}

export function renderFirewallCard(info: {
  risk: string; command: string; reasons: string[]; width?: number; color?: boolean;
}): string {
  const tone: BoxTone = info.risk === 'critical' || info.risk === 'high' ? 'error' : 'warn';
  return renderBox(`FIREWALL • ${info.risk.toUpperCase()}`, [`$ ${info.command}`, ...info.reasons.map((r) => `• ${r}`)], {
    width: info.width, color: info.color, tone,
  });
}

export function renderScorecardBox(
  lines: string[],
  ok: boolean,
  opts?: { width?: number; color?: boolean },
): string {
  return renderBox(ok ? 'SCORECARD • PASS' : 'SCORECARD • WARN', lines, {
    width: opts?.width, color: opts?.color, tone: ok ? 'ok' : 'warn',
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
  opts?: { color?: boolean; width?: number; numbered?: boolean },
): string[] {
  const width = getTermWidth(opts?.width);
  const color = supportsColor(opts?.color);
  const pageSize = Math.max(1, state.pageSize ?? 10);
  const lines = [truncateVisible(paint(prompt, BOLD, color), width)];
  if (state.query !== undefined) lines.push(truncateVisible(`${paint('Filter:', DIM, color)} ${state.query}`, width));
  if (options.length === 0) return [...lines, paint('  (no matches)', DIM, color)];

  const start = Math.max(0, Math.min(state.scrollOffset ?? 0, Math.max(0, options.length - pageSize)));
  const slice = options.slice(start, start + pageSize);
  let lastGroup: string | undefined;
  for (let i = 0; i < slice.length; i++) {
    const opt = slice[i]!;
    const idx = start + i;
    if (opt.group && opt.group !== lastGroup) {
      lines.push(truncateVisible(paint(`  ${opt.group}`, `${DIM}${TONE.accent}`, color), width));
      lastGroup = opt.group;
    }
    const active = idx === state.cursor;
    const prefix = opts?.numbered ? `${idx + 1}) ` : active ? paint('▸ ', TONE.accent, color) : '  ';
    const label = active && !opts?.numbered ? paint(opt.label, `${BOLD}${TONE.accent}`, color) : opt.label;
    lines.push(truncateVisible(`${prefix}${label}${opt.hint ? `  ${paint(opt.hint, DIM, color)}` : ''}`, width));
  }
  if (options.length > pageSize) lines.push(paint(`  (${start + 1}-${start + slice.length} of ${options.length})`, DIM, color));
  return lines;
}

export async function selectMenu<T = string>(
  prompt: string,
  options: SelectOption<T>[],
  io: UiIO,
  opts?: { searchable?: boolean; pageSize?: number; defaultIndex?: number; color?: boolean; width?: number },
): Promise<T | null> {
  if (options.length === 0) return null;
  const color = supportsColor(opts?.color);
  const width = getTermWidth(opts?.width);
  const pageSize = Math.max(1, opts?.pageSize ?? 10);
  const defaultIdx = Math.max(0, Math.min(opts?.defaultIndex ?? 0, options.length - 1));

  if (!canUseRawTty(io)) {
    io.print(formatMenuLines(prompt, options, { cursor: defaultIdx, pageSize: options.length }, {
      color, width, numbered: true,
    }).join('\n'));
    const ans = (await io.ask(renderPromptPrefix(color))).trim();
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
    }, { color, width });
    lines.push(truncateVisible(paint(
      searchable ? '↑/↓ move • type filter • Enter ok • Esc cancel' : '↑/↓ j/k move • Enter ok • Esc cancel',
      DIM, color,
    ), width));
    if (drawn > 0) process.stdout.write(`\x1b[${drawn}A\r\x1b[J`);
    process.stdout.write(`${lines.join('\n')}\n`);
    drawn = lines.length;
  };

  return new Promise<T | null>((resolve) => {
    let settled = false;
    const finish = (value: T | null): void => {
      if (settled) return;
      settled = true;
      stdin.removeListener('data', onData);
      if (drawn > 0) process.stdout.write(`\x1b[${drawn}A\r\x1b[J`);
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
  opts?: { defaultAllow?: boolean; color?: boolean },
): Promise<boolean> {
  const color = supportsColor(opts?.color);
  if (!canUseRawTty(io)) {
    const ans = (await io.ask(`${prompt} [Allow / Deny] (y/N): `)).trim().toLowerCase();
    return ans === 'y' || ans === 'yes' || ans === 'allow';
  }
  const stdin = process.stdin;
  const wasRaw = Boolean(stdin.isRaw);
  const prevEncoding = stdin.readableEncoding;
  let allow = Boolean(opts?.defaultAllow);
  const draw = (): void => {
    const yes = allow ? paint('[Allow]', `${BOLD}${TONE.ok}`, color) : paint(' Allow ', DIM, color);
    const no = !allow ? paint('[Deny]', `${BOLD}${TONE.error}`, color) : paint(' Deny ', DIM, color);
    process.stdout.write(`\r\x1b[K${prompt}  ${yes}  ${no}`);
  };
  return new Promise<boolean>((resolve) => {
    let settled = false;
    const finish = (ok: boolean): void => {
      if (settled) return;
      settled = true;
      stdin.removeListener('data', onData);
      process.stdout.write('\r\x1b[K');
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
  private readonly active: boolean;
  private readonly width: number;
  private timer: NodeJS.Timeout | undefined;
  private frame = 0;
  private text = '';

  constructor(opts?: {
    stream?: { write: (s: string) => unknown; isTTY?: boolean };
    color?: boolean; enabled?: boolean; width?: number;
  }) {
    this.stream = opts?.stream ?? process.stderr;
    this.color = supportsColor(opts?.color);
    this.width = getTermWidth(opts?.width);
    this.active = opts?.enabled !== false && Boolean(this.stream.isTTY);
  }

  private render(): void {
    const glyph = paint(SPINNER_FRAMES[this.frame % SPINNER_FRAMES.length]!, TONE.accent, this.color);
    this.stream.write(`\r\x1b[K${glyph} ${truncateVisible(this.text, Math.max(1, this.width - 3))}`);
    this.frame++;
  }

  start(text: string): void {
    this.text = text;
    if (!this.active) return;
    this.render();
    if (!this.timer) {
      this.timer = setInterval(() => this.render(), 80);
      this.timer.unref();
    }
  }

  update(text: string): void {
    this.text = text;
    if (this.active && this.timer) this.render();
  }

  succeed(text?: string): void {
    const msg = text ?? this.text;
    this.stop();
    if (this.active) this.stream.write(`${paint('✓', TONE.ok, this.color)} ${truncateVisible(msg, this.width - 3)}\n`);
  }

  fail(text?: string): void {
    const msg = text ?? this.text;
    this.stop();
    if (this.active) this.stream.write(`${paint('✗', TONE.error, this.color)} ${truncateVisible(msg, this.width - 3)}\n`);
  }

  stop(): void {
    if (this.timer) { clearInterval(this.timer); this.timer = undefined; }
    if (this.active) this.stream.write('\r\x1b[K');
  }
}
