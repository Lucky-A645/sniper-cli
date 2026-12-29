import path from 'node:path';
import readline from 'node:readline';
import {
  formatMenuLines, getTermWidth, stripAnsi, supportsColor,
  truncateVisible, visibleLen, type SelectOption, type UiTheme,
} from './ui.js';

export const MODE_CYCLE = ['auto', 'fast', 'loop', 'orchestrator', 'plan'] as const;

export function cycleMode(current: string): (typeof MODE_CYCLE)[number] {
  const idx = MODE_CYCLE.indexOf(current as (typeof MODE_CYCLE)[number]);
  return MODE_CYCLE[(idx + 1) % MODE_CYCLE.length]!;
}

export interface SlashItem { name: string; description: string; }
export interface PopupItem { label: string; insert: string; description?: string; }
export interface PopupState {
  kind: 'slash' | 'at' | 'none';
  query: string;
  tokenStart: number;
  tokenEnd: number;
  items: PopupItem[];
  cursor: number;
}
export interface PromptInputState {
  line: string;
  cursor: number;
  prevLines: string[];
  popup: PopupState;
  ctrlCArmed: boolean;
}
export interface ReadPromptOptions {
  prefix: string;
  divider: string;
  footer: string;
  commands: SlashItem[];
  getFiles: () => string[];
  history: string[];
  width?: number;
  color?: boolean;
  theme?: UiTheme;
}
export interface ReadPromptResult { value: string; exit?: boolean; cleared?: boolean; }
export interface SessionInputStream {
  isTTY?: boolean;
  isRaw?: boolean;
  readableEncoding?: BufferEncoding | null;
  setEncoding?: (enc: BufferEncoding) => unknown;
  setRawMode?: (mode: boolean) => unknown;
  resume?: () => unknown;
  pause?: () => unknown;
  on: (event: string, listener: (...args: any[]) => void) => unknown;
  off?: (event: string, listener: (...args: any[]) => void) => unknown;
  removeListener: (event: string, listener: (...args: any[]) => void) => unknown;
}

const SYNC_START = '\x1b[?2026h';
const SYNC_END = '\x1b[?2026l';
const RESET = '\x1b[0m';
const INVERT = '\x1b[7m';
const GREY = '\x1b[90m';
const SILVER = '\x1b[37m';
const DOUBLE_CTRL_C_MS = 1500;
const EMPTY_POPUP = (pos: number): PopupState => ({
  kind: 'none', query: '', tokenStart: pos, tokenEnd: pos, items: [], cursor: 0,
});

export function getPopupState(line: string, cursorPos: number, commands: SlashItem[], files: string[]): PopupState {
  const pos = Math.max(0, Math.min(cursorPos, line.length));
  if (line.startsWith('/')) {
    const firstSpace = line.search(/\s/);
    if (firstSpace === -1 || pos <= firstSpace) {
      const tokenEnd = firstSpace === -1 ? line.length : firstSpace;
      const query = line.slice(1, pos).toLowerCase();
      const scored = commands
        .map((cmd) => {
          const clean = cmd.name.startsWith('/') ? cmd.name.slice(1) : cmd.name;
          const lower = clean.toLowerCase();
          const rank = !query ? 1 : lower === query ? 0 : lower.startsWith(query) ? 1 : lower.includes(query) ? 2 : -1;
          return rank < 0 ? null : { clean, desc: cmd.description, rank };
        })
        .filter((x): x is { clean: string; desc: string; rank: number } => x !== null)
        .sort((a, b) => a.rank - b.rank || a.clean.localeCompare(b.clean))
        .slice(0, 8);
      return {
        kind: 'slash', query, tokenStart: 0, tokenEnd, cursor: 0,
        items: scored.map((s) => ({ label: `/${s.clean}`, insert: `/${s.clean} `, description: s.desc })),
      };
    }
  }
  let tokenStart = pos;
  while (tokenStart > 0 && !/\s/.test(line[tokenStart - 1]!)) tokenStart--;
  let tokenEnd = pos;
  while (tokenEnd < line.length && !/\s/.test(line[tokenEnd]!)) tokenEnd++;
  if (line[tokenStart] === '@') {
    const query = line.slice(tokenStart + 1, pos).toLowerCase();
    const scored = files
      .filter((f) => f.length > 0)
      .map((file) => {
        const lower = file.toLowerCase();
        const base = path.posix.basename(file.replace(/\\/g, '/')).toLowerCase();
        const rank = !query ? 1 : base.startsWith(query) ? 0 : lower.startsWith(query) ? 1
          : base.includes(query) ? 2 : lower.includes(query) ? 3 : -1;
        return rank < 0 ? null : { file, rank };
      })
      .filter((x): x is { file: string; rank: number } => x !== null)
      .sort((a, b) => a.rank - b.rank || a.file.localeCompare(b.file))
      .slice(0, 6);
    return {
      kind: 'at', query, tokenStart, tokenEnd, cursor: 0,
      items: scored.map((s) => ({ label: `@${s.file}`, insert: `@${s.file} ` })),
    };
  }
  return EMPTY_POPUP(pos);
}

export function renderPopupLines(
  state: PopupState,
  opts?: { width?: number; color?: boolean; theme?: UiTheme },
): string[] {
  if (state.kind === 'none' || state.items.length === 0) return [];
  const width = getTermWidth(opts?.width);
  const theme = opts?.theme ?? 'sniper';
  const color = supportsColor(opts?.color) && theme !== 'minimal';
  const maxLabel = Math.min(
    Math.max(8, ...state.items.map((item) => visibleLen(item.label))),
    Math.max(8, Math.floor(width * 0.45)),
  );
  return state.items.map((item, idx) => {
    const active = idx === state.cursor;
    const prefix = active ? '▸ ' : '  ';
    const label = truncateVisible(item.label, maxLabel);
    const pad = ' '.repeat(Math.max(0, maxLabel - visibleLen(label)));
    const descRoom = Math.max(0, width - 2 - maxLabel - 2);
    const descText = item.description && descRoom >= 4 ? `  ${truncateVisible(item.description, descRoom)}` : '';
    const plain = truncateVisible(`${prefix}${label}${pad}${descText}`, width);
    if (!color) return plain;
    if (active) return `${INVERT}${plain}${' '.repeat(Math.max(0, width - visibleLen(plain)))}${RESET}`;
    return descText ? `${SILVER}${prefix}${label}${pad}${RESET}${GREY}${descText}${RESET}` : `${SILVER}${plain}${RESET}`;
  });
}

type KeyEvent =
  | { type: 'char'; value: string }
  | { type: 'enter' | 'tab' | 'shift_tab' | 'page_up' | 'page_down' | 'backspace' | 'delete'
      | 'up' | 'down' | 'left' | 'right' | 'home' | 'end' | 'esc'
      | 'ctrl_c' | 'ctrl_d' | 'ctrl_u' | 'ctrl_w' | 'newline' };

const ESC_SEQUENCES = [
  ['\x1b[1;2Z', 'shift_tab'], ['\x1b[Z', 'shift_tab'],
  ['\x1b[5~', 'page_up'], ['\x1b[6~', 'page_down'],
  ['\x1b[A', 'up'], ['\x1bOA', 'up'], ['\x1b[B', 'down'], ['\x1bOB', 'down'],
  ['\x1b[C', 'right'], ['\x1bOC', 'right'], ['\x1b[D', 'left'], ['\x1bOD', 'left'],
  ['\x1b[H', 'home'], ['\x1bOH', 'home'], ['\x1b[1~', 'home'],
  ['\x1b[F', 'end'], ['\x1bOF', 'end'], ['\x1b[4~', 'end'],
  ['\x1b[3~', 'delete'],
] as const;

function parseInputChunk(raw: string): KeyEvent[] {
  const events: KeyEvent[] = [];
  let i = 0;
  while (i < raw.length) {
    if (raw.startsWith('\x1b[200~', i)) {
      const end = raw.indexOf('\x1b[201~', i + 6);
      const body = end >= 0 ? raw.slice(i + 6, end) : raw.slice(i + 6);
      const clean = stripAnsi(body).replace(/\r\n/g, '\n').replace(/\r/g, '\n');
      for (const ch of Array.from(clean)) {
        if (ch === '\n') events.push({ type: 'newline' });
        else if (ch === '\t') events.push({ type: 'char', value: '  ' });
        else if (ch.charCodeAt(0) >= 32 && ch.charCodeAt(0) !== 127) events.push({ type: 'char', value: ch });
      }
      i = end >= 0 ? end + 6 : raw.length;
      continue;
    }
    if (raw[i] === '\x1b') {
      const rest = raw.slice(i);
      const hit = ESC_SEQUENCES.find(([code]) => rest.startsWith(code));
      if (hit) { events.push({ type: hit[1] }); i += hit[0].length; continue; }
      const osc = rest.match(/^\x1b\][^\x07]*(?:\x07|\x1b\\)/);
      if (osc) { i += osc[0].length; continue; }
      events.push({ type: 'esc' });
      const unknown = rest.match(/^\x1b\[[0-?]*[ -/]*[@-~]/);
      i += unknown ? unknown[0].length : 1;
      continue;
    }
    const ch = raw[i]!;
    if (ch === '\x03') events.push({ type: 'ctrl_c' });
    else if (ch === '\x04') events.push({ type: 'ctrl_d' });
    else if (ch === '\x15') events.push({ type: 'ctrl_u' });
    else if (ch === '\x17') events.push({ type: 'ctrl_w' });
    else if (ch === '\x01') events.push({ type: 'home' });
    else if (ch === '\x05') events.push({ type: 'end' });
    else if (ch === '\t') events.push({ type: 'tab' });
    else if (ch === '\x7f' || ch === '\b') events.push({ type: 'backspace' });
    else if (ch === '\r') { if (raw[i + 1] === '\n') i++; events.push({ type: 'enter' }); }
    else if (ch === '\n') events.push({ type: 'enter' });
    else if (ch.charCodeAt(0) >= 32 && ch.charCodeAt(0) !== 127) {
      const cp = raw.codePointAt(i);
      const glyph = cp !== undefined ? String.fromCodePoint(cp) : ch;
      events.push({ type: 'char', value: glyph });
      i += glyph.length - 1;
    }
    i++;
  }
  return events;
}

const stepLeft = (text: string, cursor: number): number => {
  if (cursor <= 0) return 0;
  const parts = Array.from(text.slice(0, cursor));
  parts.pop();
  return parts.join('').length;
};

const stepRight = (text: string, cursor: number): number => {
  if (cursor >= text.length) return text.length;
  const cp = text.codePointAt(cursor);
  return Math.min(text.length, cursor + (cp !== undefined && cp > 0xffff ? 2 : 1));
};

function applyLineEdit(
  ev: KeyEvent,
  text: string,
  cursor: number,
  sanitize = false,
): { text: string; cursor: number; mutates: boolean } | null {
  if (ev.type === 'left') return { text, cursor: stepLeft(text, cursor), mutates: false };
  if (ev.type === 'right') return { text, cursor: stepRight(text, cursor), mutates: false };
  if (ev.type === 'home') return { text, cursor: 0, mutates: false };
  if (ev.type === 'end') return { text, cursor: text.length, mutates: false };
  if (ev.type === 'ctrl_u') return { text: text.slice(cursor), cursor: 0, mutates: true };
  if (ev.type === 'ctrl_w') {
    const left = text.slice(0, cursor).replace(/\s+$/, '').replace(/\S+$/, '');
    return { text: `${left}${text.slice(cursor)}`, cursor: left.length, mutates: true };
  }
  if (ev.type === 'backspace') {
    if (cursor <= 0) return { text, cursor, mutates: true };
    const prev = stepLeft(text, cursor);
    return { text: `${text.slice(0, prev)}${text.slice(cursor)}`, cursor: prev, mutates: true };
  }
  if (ev.type === 'delete') {
    if (cursor >= text.length) return { text, cursor, mutates: false };
    const next = stepRight(text, cursor);
    return { text: `${text.slice(0, cursor)}${text.slice(next)}`, cursor, mutates: true };
  }
  if (ev.type === 'char') {
    const clean = sanitize
      ? Array.from(stripAnsi(ev.value)).filter((c) => c.charCodeAt(0) >= 32 && c.charCodeAt(0) !== 127).join('')
      : ev.value;
    if (!clean) return { text, cursor, mutates: false };
    return { text: `${text.slice(0, cursor)}${clean}${text.slice(cursor)}`, cursor: cursor + clean.length, mutates: true };
  }
  return null;
}

function filterMenuOptions<T>(options: SelectOption<T>[], query: string): SelectOption<T>[] {
  const q = query.trim().toLowerCase();
  return q ? options.filter((o) => `${o.label} ${o.hint ?? ''} ${String(o.value)}`.toLowerCase().includes(q)) : options;
}

type ConsumerKind = 'idle' | 'prompt' | 'line' | 'select' | 'confirm';
interface Consumer { onEvents: (events: KeyEvent[]) => void; onEof: () => void; }

export class SessionInput {
  private readonly stdin: SessionInputStream;
  private started = false;
  private disposed = false;
  private eof = false;
  private wasRaw = false;
  private prevEncoding: BufferEncoding | null = null;
  private activeKind: ConsumerKind = 'idle';
  private activeConsumer: Consumer | null = null;
  private abortHandler: (() => void) | null = null;

  private readonly onData = (chunk: string | Buffer): void => {
    const events = parseInputChunk(typeof chunk === 'string' ? chunk : chunk.toString('utf8'));
    if (events.length === 0) return;
    const abort = this.abortHandler;
    let forward = events;
    if (abort) {
      let filtered: KeyEvent[] | null = null;
      for (let i = 0; i < events.length; i++) {
        const ev = events[i]!;
        if (ev.type === 'ctrl_c') {
          abort();
          if (!filtered) filtered = events.slice(0, i);
        } else if (filtered) filtered.push(ev);
      }
      forward = filtered ?? events;
    }
    const consumer = this.activeConsumer;
    if (consumer && forward.length > 0) consumer.onEvents(forward);
  };

  private readonly onEnd = (): void => {
    this.eof = true;
    const consumer = this.activeConsumer;
    if (consumer) { this.activeConsumer = null; this.activeKind = 'idle'; consumer.onEof(); }
  };

  private readonly onError = (err: unknown): void => {
    // Keep the session alive across transient tty read errors; only real EOF/exit ends input.
    void err;
  };

  constructor(opts?: { stdin?: SessionInputStream }) {
    this.stdin = opts?.stdin ?? process.stdin;
  }

  start(): boolean {
    if (this.disposed) return false;
    if (this.started) return true;
    this.wasRaw = Boolean(this.stdin.isRaw);
    this.prevEncoding = this.stdin.readableEncoding ?? null;
    try { this.stdin.setEncoding?.('utf8'); } catch (err) { void err; }
    try { this.stdin.setRawMode?.(true); } catch (err) { void err; }
    this.stdin.on('data', this.onData);
    this.stdin.on('end', this.onEnd);
    this.stdin.on('error', this.onError);
    try { this.stdin.resume?.(); } catch (err) { void err; }
    this.started = true;
    return true;
  }

  isActive(): boolean { return this.started && !this.disposed; }
  setActiveAbort(handler: (() => void) | null): void { this.abortHandler = handler; }

  private mountConsumer(kind: Exclude<ConsumerKind, 'idle'>, consumer: Consumer): void {
    const prev = this.activeConsumer;
    this.activeConsumer = consumer;
    this.activeKind = kind;
    if (prev && prev !== consumer) prev.onEof();
  }

  private releaseConsumer(consumer: Consumer): void {
    if (this.activeConsumer === consumer) { this.activeConsumer = null; this.activeKind = 'idle'; }
  }

  readPrompt(opts: {
    commands: SlashItem[];
    getFiles: () => string[];
    history: string[];
    onState: (state: PromptInputState) => void;
    onShiftTab?: () => void;
    onScroll?: (deltaLines: number) => void;
    onCtrlCWhenEmpty?: () => void;
  }): Promise<ReadPromptResult> {
    if (this.disposed || this.eof || !this.start()) return Promise.resolve({ value: '', exit: true });
    const files = opts.getFiles();
    let prevLines: string[] = [];
    let line = '';
    let cursor = 0;
    let popupCursor = 0;
    let popupDismissed = false;
    let historyIdx = -1;
    let historyDraft = '';
    let lastCtrlC = 0;
    let disarmTimer: NodeJS.Timeout | undefined;
    let settled = false;

    const clearDisarm = (): void => { if (disarmTimer) { clearTimeout(disarmTimer); disarmTimer = undefined; } };
    const computePopup = (): PopupState => {
      if (popupDismissed) return EMPTY_POPUP(cursor);
      const state = getPopupState(line, cursor, opts.commands, files);
      if (state.items.length > 0) state.cursor = Math.max(0, Math.min(popupCursor, state.items.length - 1));
      return state;
    };
    const applyPopupItem = (state: PopupState, keepSpace: boolean): void => {
      const item = state.items[state.cursor];
      if (!item) return;
      const insertText = keepSpace ? item.insert : item.insert.trimEnd();
      line = `${line.slice(0, state.tokenStart)}${insertText}${line.slice(state.tokenEnd)}`;
      cursor = state.tokenStart + insertText.length;
      popupCursor = 0;
      popupDismissed = false;
    };
    const emitState = (): void => {
      if (settled) return;
      const ctrlCArmed = lastCtrlC > 0 && Date.now() - lastCtrlC < DOUBLE_CTRL_C_MS && !line && prevLines.length === 0;
      opts.onState({ line, cursor, prevLines: [...prevLines], popup: computePopup(), ctrlCArmed });
    };
    const armCtrlC = (): void => {
      clearDisarm();
      lastCtrlC = Date.now();
      disarmTimer = setTimeout(() => { disarmTimer = undefined; lastCtrlC = 0; emitState(); }, DOUBLE_CTRL_C_MS);
      disarmTimer.unref?.();
    };

    return new Promise<ReadPromptResult>((resolve) => {
      const finish = (result: ReadPromptResult): void => {
        if (settled) return;
        settled = true;
        clearDisarm();
        this.releaseConsumer(consumer);
        resolve(result);
      };
      const consumer: Consumer = {
        onEof: () => finish({ value: '', exit: true }),
        onEvents: (events) => {
          for (let i = 0; i < events.length; i++) {
            const ev = events[i]!;
            if (ev.type === 'ctrl_c') {
              if (line.length > 0 || prevLines.length > 0) {
                prevLines = []; line = ''; cursor = 0; popupCursor = 0; popupDismissed = false;
                historyIdx = -1; historyDraft = ''; armCtrlC();
              } else if (lastCtrlC > 0 && Date.now() - lastCtrlC < DOUBLE_CTRL_C_MS) {
                finish({ value: '', exit: true });
                return;
              } else { armCtrlC(); opts.onCtrlCWhenEmpty?.(); }
              continue;
            }
            clearDisarm();
            lastCtrlC = 0;
            if (ev.type === 'ctrl_d') { if (!line && prevLines.length === 0) { finish({ value: '', exit: true }); return; } continue; }
            if (ev.type === 'shift_tab') { opts.onShiftTab?.(); continue; }
            if (ev.type === 'esc') { popupDismissed = true; continue; }
            if (ev.type === 'page_up' || ev.type === 'page_down') {
              const popup = computePopup();
              if (popup.kind === 'none' || popup.items.length === 0) opts.onScroll?.(ev.type === 'page_up' ? 8 : -8);
              continue;
            }
            if (ev.type === 'newline') {
              prevLines.push(line.slice(0, cursor)); line = line.slice(cursor); cursor = 0; popupDismissed = true; continue;
            }
            if (ev.type === 'enter') {
              const hasMore = events.slice(i + 1).some((n) => n.type === 'char' || n.type === 'enter' || n.type === 'newline');
              if (hasMore) {
                prevLines.push(line.slice(0, cursor)); line = line.slice(cursor); cursor = 0; popupDismissed = true; continue;
              }
              if (line.endsWith('\\') && cursor === line.length) {
                prevLines.push(line.slice(0, -1)); line = ''; cursor = 0; popupDismissed = false; continue;
              }
              const popup = computePopup();
              if (popup.kind !== 'none' && popup.items.length > 0) {
                const active = popup.items[popup.cursor]!;
                const typed = line.slice(popup.tokenStart, popup.tokenEnd);
                if (popup.kind === 'at' && typed !== active.label) { applyPopupItem(popup, true); continue; }
                if (popup.kind === 'slash' && typed !== active.label && (popup.query.length > 0 || popup.cursor > 0)) {
                  applyPopupItem(popup, false); continue;
                }
              }
              finish({ value: [...prevLines, line].join('\n') });
              return;
            }
            if (ev.type === 'tab') {
              const popup = computePopup();
              if (popup.kind !== 'none' && popup.items.length > 0) applyPopupItem(popup, true);
              continue;
            }
            if (ev.type === 'up') {
              const popup = computePopup();
              if (popup.kind !== 'none' && popup.items.length > 0) {
                popupCursor = (popup.cursor - 1 + popup.items.length) % popup.items.length;
              } else if (opts.history.length > 0) {
                if (historyIdx === -1) historyDraft = line;
                if (historyIdx < opts.history.length - 1) {
                  historyIdx++; line = opts.history[opts.history.length - 1 - historyIdx]!; cursor = line.length; popupDismissed = true;
                }
              }
              continue;
            }
            if (ev.type === 'down') {
              const popup = computePopup();
              if (popup.kind !== 'none' && popup.items.length > 0) {
                popupCursor = (popup.cursor + 1) % popup.items.length;
              } else if (historyIdx >= 0) {
                historyIdx--;
                line = historyIdx === -1 ? historyDraft : opts.history[opts.history.length - 1 - historyIdx]!;
                cursor = line.length; popupDismissed = true;
              }
              continue;
            }
            if (ev.type === 'backspace' && cursor === 0 && prevLines.length > 0) {
              const prev = prevLines.pop()!;
              cursor = prev.length; line = `${prev}${line}`; popupCursor = 0; popupDismissed = false; continue;
            }
            const edited = applyLineEdit(ev, line, cursor, false);
            if (edited) {
              line = edited.text; cursor = edited.cursor;
              if (edited.mutates) { popupCursor = 0; popupDismissed = false; }
            }
          }
          emitState();
        },
      };
      this.mountConsumer('prompt', consumer);
      emitState();
    });
  }

  askLine(opts: {
    prompt: string;
    secret?: boolean;
    onRender: (prompt: string, value: string, secret: boolean) => void;
  }): Promise<string> {
    if (this.disposed || this.eof || !this.start()) return Promise.reject(new Error('EOF'));
    const secret = Boolean(opts.secret);
    let value = '';
    let cursor = 0;
    let settled = false;
    const emitRender = (): void => {
      if (!settled) opts.onRender(opts.prompt, secret ? '*'.repeat(Array.from(value).length) : value, secret);
    };
    return new Promise<string>((resolve, reject) => {
      const finish = (cb: () => void): void => {
        if (settled) return;
        settled = true; this.releaseConsumer(consumer); cb();
      };
      const consumer: Consumer = {
        onEof: () => finish(() => reject(new Error('EOF'))),
        onEvents: (events) => {
          for (const ev of events) {
            if (ev.type === 'ctrl_c') { finish(() => reject(new Error('Interrupted'))); return; }
            if (ev.type === 'ctrl_d') { if (!value) { finish(() => reject(new Error('EOF'))); return; } continue; }
            if (ev.type === 'enter') { finish(() => resolve(value)); return; }
            const edited = applyLineEdit(ev, value, cursor, secret);
            if (edited) { value = edited.text; cursor = edited.cursor; }
          }
          emitRender();
        },
      };
      this.mountConsumer('line', consumer);
      emitRender();
    });
  }

  selectOverlay<T = string>(opts: {
    title: string;
    options: SelectOption<T>[];
    searchable?: boolean;
    pageSize?: number;
    defaultIndex?: number;
    onRender: (title: string, lines: string[]) => void;
    width?: number;
    color?: boolean;
    theme?: UiTheme;
  }): Promise<T | null> {
    if (opts.options.length === 0 || this.disposed || this.eof || !this.start()) return Promise.resolve(null);
    const width = getTermWidth(opts.width);
    const theme = opts.theme ?? 'sniper';
    const color = supportsColor(opts.color) && theme !== 'minimal';
    const searchable = Boolean(opts.searchable);
    const pageSize = Math.max(1, opts.pageSize ?? 10);
    let query = '';
    let cursor = Math.max(0, Math.min(opts.defaultIndex ?? 0, opts.options.length - 1));
    let scrollOffset = 0;
    let settled = false;
    const emitRender = (): void => {
      if (settled) return;
      const filtered = filterMenuOptions(opts.options, query);
      if (cursor >= filtered.length) cursor = Math.max(0, filtered.length - 1);
      if (cursor < scrollOffset) scrollOffset = cursor;
      if (cursor >= scrollOffset + pageSize) scrollOffset = cursor - pageSize + 1;
      const lines = formatMenuLines(opts.title, filtered, {
        cursor, query: searchable ? query : undefined, pageSize, scrollOffset,
      }, { color, width, theme });
      const hint = searchable ? '↑/↓ move · type filter · Enter ok · Esc cancel' : '↑/↓ j/k move · Enter ok · Esc cancel';
      lines.push(truncateVisible(color ? `${GREY}${hint}${RESET}` : hint, width));
      opts.onRender(opts.title, lines);
    };
    return new Promise<T | null>((resolve) => {
      const finish = (value: T | null): void => {
        if (settled) return;
        settled = true; this.releaseConsumer(consumer); resolve(value);
      };
      const consumer: Consumer = {
        onEof: () => finish(null),
        onEvents: (events) => {
          for (const ev of events) {
            const filtered = filterMenuOptions(opts.options, query);
            if (ev.type === 'esc' || ev.type === 'ctrl_c') { finish(null); return; }
            if (ev.type === 'enter') {
              const chosen = filtered[cursor];
              if (chosen) finish(chosen.value);
              else if (searchable && /^\d+$/.test(query.trim())) {
                const n = Number(query.trim());
                finish(n >= 1 && n <= opts.options.length ? opts.options[n - 1]!.value : null);
              } else finish(null);
              return;
            }
            if (ev.type === 'up' || (!searchable && ev.type === 'char' && ev.value === 'k')) {
              if (filtered.length > 0) cursor = (cursor - 1 + filtered.length) % filtered.length;
            } else if (ev.type === 'down' || (!searchable && ev.type === 'char' && ev.value === 'j')) {
              if (filtered.length > 0) cursor = (cursor + 1) % filtered.length;
            } else if (ev.type === 'page_up') cursor = Math.max(0, cursor - pageSize);
            else if (ev.type === 'page_down') cursor = filtered.length > 0 ? Math.min(filtered.length - 1, cursor + pageSize) : 0;
            else if (searchable && ev.type === 'backspace') {
              const parts = Array.from(query); parts.pop(); query = parts.join(''); cursor = 0; scrollOffset = 0;
            } else if (searchable && ev.type === 'ctrl_u') { query = ''; cursor = 0; scrollOffset = 0; }
            else if (searchable && ev.type === 'char') { query += ev.value; cursor = 0; scrollOffset = 0; }
            else if (!searchable && ev.type === 'char' && /^[1-9]$/.test(ev.value)) {
              const n = Number(ev.value);
              if (n <= opts.options.length) cursor = n - 1;
            }
          }
          emitRender();
        },
      };
      this.mountConsumer('select', consumer);
      emitRender();
    });
  }

  confirmOverlay(opts: {
    prompt: string;
    detailLines?: string[];
    defaultAllow?: boolean;
    onRender: (title: string, lines: string[]) => void;
    width?: number;
    color?: boolean;
    theme?: UiTheme;
  }): Promise<boolean> {
    if (this.disposed || this.eof || !this.start()) return Promise.resolve(false);
    const width = getTermWidth(opts.width);
    const theme = opts.theme ?? 'sniper';
    const color = supportsColor(opts.color) && theme !== 'minimal';
    let allow = Boolean(opts.defaultAllow);
    let settled = false;
    const emitRender = (): void => {
      if (settled) return;
      const lines = (opts.detailLines ?? []).map((l) => truncateVisible(l, width));
      const yes = color ? (allow ? `${INVERT}[ Allow ]${RESET}` : `${GREY}[ Allow ]${RESET}`) : (allow ? '▸[ Allow ]' : ' [ Allow ]');
      const no = color ? (!allow ? `${INVERT}[ Deny ]${RESET}` : `${GREY}[ Deny ]${RESET}`) : (!allow ? '▸[ Deny ]' : ' [ Deny ]');
      const hint = '←/→ Tab toggle · y allow · n deny · Enter confirm';
      lines.push(truncateVisible(`${yes}  ${no}`, width));
      lines.push(truncateVisible(color ? `${GREY}${hint}${RESET}` : hint, width));
      opts.onRender(opts.prompt, lines);
    };
    return new Promise<boolean>((resolve) => {
      const finish = (ok: boolean): void => {
        if (settled) return;
        settled = true; this.releaseConsumer(consumer); resolve(ok);
      };
      const consumer: Consumer = {
        onEof: () => finish(false),
        onEvents: (events) => {
          let changed = false;
          for (const ev of events) {
            if (ev.type === 'esc' || ev.type === 'ctrl_c' || ev.type === 'ctrl_d') { finish(false); return; }
            if (ev.type === 'enter') { finish(allow); return; }
            if (ev.type === 'left' || ev.type === 'right' || ev.type === 'tab') { allow = !allow; changed = true; }
            else if (ev.type === 'char') {
              if (/^[yYaA]$/.test(ev.value)) { finish(true); return; }
              if (/^[nNdD]$/.test(ev.value)) { finish(false); return; }
              if (/^[hHlL]$/.test(ev.value)) { allow = !allow; changed = true; }
            }
          }
          if (changed) emitRender();
        },
      };
      this.mountConsumer('confirm', consumer);
      emitRender();
    });
  }

  dispose(): void {
    if (this.disposed) return;
    this.disposed = true;
    const consumer = this.activeConsumer;
    this.activeConsumer = null;
    this.activeKind = 'idle';
    this.abortHandler = null;
    if (consumer) consumer.onEof();
    if (!this.started) return;
    this.stdin.removeListener('data', this.onData);
    this.stdin.removeListener('end', this.onEnd);
    this.stdin.removeListener('error', this.onError);
    try { this.stdin.setRawMode?.(this.wasRaw); } catch (err) { void err; }
    try { if (this.prevEncoding) this.stdin.setEncoding?.(this.prevEncoding); } catch (err) { void err; }
    try { this.stdin.pause?.(); } catch (err) { void err; }
    this.started = false;
  }
}

function readLineFallback(prefix: string): Promise<ReadPromptResult> {
  const rl = readline.createInterface({ input: process.stdin, output: process.stdout, terminal: false });
  return new Promise<ReadPromptResult>((resolve) => {
    let settled = false;
    rl.once('close', () => { if (!settled) { settled = true; resolve({ value: '', exit: true }); } });
    rl.question(prefix, (answer) => { if (!settled) { settled = true; rl.close(); resolve({ value: answer }); } });
  });
}

export async function readInteractivePrompt(opts: ReadPromptOptions): Promise<ReadPromptResult> {
  const stdin = process.stdin;
  const stdout = process.stdout;
  if (!stdin.isTTY || typeof stdin.setRawMode !== 'function') return readLineFallback(opts.prefix);

  const width = getTermWidth(opts.width);
  const theme = opts.theme ?? 'sniper';
  const color = supportsColor(opts.color) && theme !== 'minimal';
  const prefixLen = visibleLen(opts.prefix);
  let drawnRows = 0;
  let cursorRow = 0;

  const clearDrawn = (): string => `${cursorRow > 0 ? `\x1b[${cursorRow}A` : ''}\r\x1b[J`;
  const drawState = (state: PromptInputState): void => {
    const rows: string[] = [truncateVisible(opts.divider, width)];
    for (const prev of state.prevLines) rows.push(truncateVisible(`${color ? GREY : ''}… ${prev}${color ? RESET : ''}`, width));
    const promptAvail = Math.max(8, width - prefixLen);
    const viewOffset = state.cursor > promptAvail - 1 ? state.cursor - (promptAvail - 1) : 0;
    const inputRowIdx = rows.length;
    rows.push(`${opts.prefix}${state.line.slice(viewOffset, viewOffset + promptAvail)}`);
    const inputCol = Math.min(width - 1, prefixLen + (state.cursor - viewOffset));
    for (const pLine of renderPopupLines(state.popup, { width, color, theme })) rows.push(pLine);
    rows.push(state.ctrlCArmed
      ? truncateVisible(`${color ? GREY : ''}press Ctrl+C again to exit${color ? RESET : ''}`, width)
      : truncateVisible(opts.footer, width));
    const moveUp = rows.length - 1 - inputRowIdx;
    const park = `${moveUp > 0 ? `\x1b[${moveUp}A` : ''}\r${inputCol > 0 ? `\x1b[${inputCol}C` : ''}`;
    stdout.write(`${SYNC_START}${drawnRows > 0 ? clearDrawn() : ''}${rows.map((r) => `\x1b[2K${r}`).join('\n')}${park}${SYNC_END}`);
    drawnRows = rows.length;
    cursorRow = inputRowIdx;
  };

  const session = new SessionInput({ stdin });
  try {
    const result = await session.readPrompt({
      commands: opts.commands, getFiles: opts.getFiles, history: opts.history, onState: drawState,
    });
    if (drawnRows > 0) stdout.write(`${SYNC_START}${clearDrawn()}${SYNC_END}`);
    return result;
  } catch (err) {
    try { if (drawnRows > 0) stdout.write(`${SYNC_START}${clearDrawn()}${SYNC_END}`); } catch (writeErr) { void writeErr; }
    process.stderr.write(`sniper: input error: ${err instanceof Error ? err.message : String(err)}\n`);
    session.dispose();
    return await readLineFallback(opts.prefix);
  } finally {
    session.dispose();
  }
}
