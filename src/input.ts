import path from 'node:path';
import readline from 'node:readline';
import { getTermWidth, supportsColor, truncateVisible, visibleLen, type UiTheme } from './ui.js';

export interface SlashItem {
  name: string;
  description: string;
}

export interface PopupItem {
  label: string;
  insert: string;
  description?: string;
}

export interface PopupState {
  kind: 'slash' | 'at' | 'none';
  query: string;
  tokenStart: number;
  tokenEnd: number;
  items: PopupItem[];
  cursor: number;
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

export interface ReadPromptResult {
  value: string;
  exit?: boolean;
  cleared?: boolean;
}

const SYNC_START = '\x1b[?2026h';
const SYNC_END = '\x1b[?2026l';
const RESET = '\x1b[0m';
const INVERT = '\x1b[7m';
const GREY = '\x1b[90m';
const SILVER = '\x1b[37m';
const EMPTY_POPUP = (pos: number): PopupState => ({
  kind: 'none', query: '', tokenStart: pos, tokenEnd: pos, items: [], cursor: 0,
});

export function getPopupState(
  line: string,
  cursorPos: number,
  commands: SlashItem[],
  files: string[],
): PopupState {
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
          let rank = -1;
          if (!query) rank = 1;
          else if (lower === query) rank = 0;
          else if (lower.startsWith(query)) rank = 1;
          else if (lower.includes(query)) rank = 2;
          return rank < 0 ? null : { clean, desc: cmd.description, rank };
        })
        .filter((x): x is { clean: string; desc: string; rank: number } => x !== null)
        .sort((a, b) => a.rank - b.rank || a.clean.localeCompare(b.clean))
        .slice(0, 8);

      return {
        kind: 'slash',
        query,
        tokenStart: 0,
        tokenEnd,
        items: scored.map((s) => ({ label: `/${s.clean}`, insert: `/${s.clean} `, description: s.desc })),
        cursor: 0,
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
        let rank = -1;
        if (!query) rank = 1;
        else if (base.startsWith(query)) rank = 0;
        else if (lower.startsWith(query)) rank = 1;
        else if (base.includes(query)) rank = 2;
        else if (lower.includes(query)) rank = 3;
        return rank < 0 ? null : { file, rank };
      })
      .filter((x): x is { file: string; rank: number } => x !== null)
      .sort((a, b) => a.rank - b.rank || a.file.localeCompare(b.file))
      .slice(0, 6);

    return {
      kind: 'at',
      query,
      tokenStart,
      tokenEnd,
      items: scored.map((s) => ({ label: `@${s.file}`, insert: `@${s.file} ` })),
      cursor: 0,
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
  const theme = opts?.theme ?? 'oled';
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
    const descText = item.description && descRoom >= 4
      ? `  ${truncateVisible(item.description, descRoom)}`
      : '';
    const plain = truncateVisible(`${prefix}${label}${pad}${descText}`, width);

    if (!color) return plain;
    if (active) {
      const padded = `${plain}${' '.repeat(Math.max(0, width - visibleLen(plain)))}`;
      return `${INVERT}${padded}${RESET}`;
    }
    if (descText) {
      return `${SILVER}${prefix}${label}${pad}${RESET}${GREY}${descText}${RESET}`;
    }
    return `${SILVER}${plain}${RESET}`;
  });
}

type KeyEvent =
  | { type: 'char'; value: string }
  | { type: 'enter' }
  | { type: 'tab' }
  | { type: 'backspace' }
  | { type: 'delete' }
  | { type: 'up' }
  | { type: 'down' }
  | { type: 'left' }
  | { type: 'right' }
  | { type: 'home' }
  | { type: 'end' }
  | { type: 'esc' }
  | { type: 'ctrl_c' }
  | { type: 'ctrl_d' }
  | { type: 'ctrl_u' }
  | { type: 'ctrl_w' }
  | { type: 'newline' };

function parseInputChunk(raw: string): KeyEvent[] {
  const events: KeyEvent[] = [];
  let i = 0;
  while (i < raw.length) {
    if (raw.startsWith('\x1b[200~', i)) {
      const end = raw.indexOf('\x1b[201~', i + 6);
      const body = end >= 0 ? raw.slice(i + 6, end) : raw.slice(i + 6);
      for (const ch of Array.from(body.replace(/\r\n/g, '\n').replace(/\r/g, '\n'))) {
        events.push(ch === '\n' ? { type: 'newline' } : { type: 'char', value: ch });
      }
      i = end >= 0 ? end + 6 : raw.length;
      continue;
    }
    if (raw[i] === '\x1b') {
      const rest = raw.slice(i);
      const seq = [
        ['\x1b[A', 'up'], ['\x1bOA', 'up'],
        ['\x1b[B', 'down'], ['\x1bOB', 'down'],
        ['\x1b[C', 'right'], ['\x1bOC', 'right'],
        ['\x1b[D', 'left'], ['\x1bOD', 'left'],
        ['\x1b[H', 'home'], ['\x1bOH', 'home'], ['\x1b[1~', 'home'],
        ['\x1b[F', 'end'], ['\x1bOF', 'end'], ['\x1b[4~', 'end'],
        ['\x1b[3~', 'delete'],
      ] as const;
      let matched = false;
      for (const [code, type] of seq) {
        if (rest.startsWith(code)) {
          events.push({ type });
          i += code.length;
          matched = true;
          break;
        }
      }
      if (matched) continue;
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
    else if (ch === '\r') {
      if (raw[i + 1] === '\n') i++;
      events.push({ type: 'enter' });
    } else if (ch === '\n') events.push({ type: 'enter' });
    else if (ch.charCodeAt(0) >= 32) {
      const codePoint = raw.codePointAt(i);
      const glyph = codePoint !== undefined ? String.fromCodePoint(codePoint) : ch;
      events.push({ type: 'char', value: glyph });
      i += glyph.length - 1;
    }
    i++;
  }
  return events;
}

function restoreInput(wasRaw: boolean, prevEncoding: BufferEncoding | null): void {
  try {
    process.stdin.setRawMode(wasRaw);
    if (prevEncoding) process.stdin.setEncoding(prevEncoding);
    process.stdin.pause();
  } catch (err) {
    void err;
  }
}

export async function readInteractivePrompt(opts: ReadPromptOptions): Promise<ReadPromptResult> {
  const stdin = process.stdin;
  const stdout = process.stdout;

  if (!stdin.isTTY || typeof stdin.setRawMode !== 'function') {
    const rl = readline.createInterface({ input: stdin, output: stdout, terminal: false });
    return new Promise<ReadPromptResult>((resolve) => {
      let settled = false;
      rl.once('close', () => {
        if (!settled) { settled = true; resolve({ value: '', exit: true }); }
      });
      rl.question(opts.prefix, (answer) => {
        if (!settled) { settled = true; rl.close(); resolve({ value: answer }); }
      });
    });
  }

  const width = getTermWidth(opts.width);
  const theme = opts.theme ?? 'oled';
  const color = supportsColor(opts.color) && theme !== 'minimal';
  const wasRaw = Boolean(stdin.isRaw);
  const prevEncoding = stdin.readableEncoding;
  const prefixLen = visibleLen(opts.prefix);
  const files = opts.getFiles();

  let prevLines: string[] = [];
  let line = '';
  let cursor = 0;
  let popupCursor = 0;
  let popupDismissed = false;
  let historyIdx = -1;
  let historyDraft = '';
  let lastCtrlC = 0;
  let drawnRows = 0;
  let cursorRow = 0;

  const computePopup = (): PopupState => {
    if (popupDismissed) return EMPTY_POPUP(cursor);
    const state = getPopupState(line, cursor, opts.commands, files);
    if (state.items.length === 0) return state;
    state.cursor = Math.max(0, Math.min(popupCursor, state.items.length - 1));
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

  const clearDrawn = (): string => {
    const up = cursorRow > 0 ? `\x1b[${cursorRow}A` : '';
    return drawnRows > 0 ? `${up}\r\x1b[J` : '';
  };

  const draw = (): void => {
    const popup = computePopup();
    const rows: string[] = [truncateVisible(opts.divider, width)];
    for (const prev of prevLines) {
      rows.push(truncateVisible(`${color ? GREY : ''}… ${prev}${color ? RESET : ''}`, width));
    }

    const promptAvail = Math.max(8, width - prefixLen);
    const viewOffset = cursor > promptAvail - 1 ? cursor - (promptAvail - 1) : 0;
    const visibleInput = line.slice(viewOffset, viewOffset + promptAvail);
    const inputRowIdx = rows.length;
    rows.push(`${opts.prefix}${visibleInput}`);
    const inputCol = Math.min(width - 1, prefixLen + (cursor - viewOffset));

    for (const pLine of renderPopupLines(popup, { width, color, theme })) {
      rows.push(pLine);
    }

    const ctrlCArmed = lastCtrlC > 0 && Date.now() - lastCtrlC < 1500 && !line && prevLines.length === 0;
    const footerText = ctrlCArmed
      ? truncateVisible(`${color ? GREY : ''}press Ctrl+C again to exit${color ? RESET : ''}`, width)
      : truncateVisible(opts.footer, width);
    rows.push(footerText);

    const rendered = rows.map((r) => `\x1b[2K${r}`).join('\n');
    const moveUp = rows.length - 1 - inputRowIdx;
    const park = `${moveUp > 0 ? `\x1b[${moveUp}A` : ''}\r${inputCol > 0 ? `\x1b[${inputCol}C` : ''}`;
    stdout.write(`${SYNC_START}${clearDrawn()}${rendered}${park}${SYNC_END}`);
    drawnRows = rows.length;
    cursorRow = inputRowIdx;
  };

  return new Promise<ReadPromptResult>((resolve) => {
    let settled = false;
    const finish = (result: ReadPromptResult): void => {
      if (settled) return;
      settled = true;
      stdin.removeListener('data', onData);
      stdout.write(`${SYNC_START}${clearDrawn()}${SYNC_END}`);
      restoreInput(wasRaw, prevEncoding);
      resolve(result);
    };

    const onData = (chunk: string | Buffer): void => {
      const raw = typeof chunk === 'string' ? chunk : chunk.toString('utf8');
      const events = parseInputChunk(raw);

      for (let evIdx = 0; evIdx < events.length; evIdx++) {
        const ev = events[evIdx]!;
        if (ev.type === 'ctrl_c') {
          if (line.length > 0 || prevLines.length > 0) {
            prevLines = [];
            line = '';
            cursor = 0;
            popupCursor = 0;
            popupDismissed = false;
            historyIdx = -1;
            lastCtrlC = Date.now();
          } else if (lastCtrlC > 0 && Date.now() - lastCtrlC < 1500) {
            finish({ value: '', exit: true });
            return;
          } else {
            lastCtrlC = Date.now();
          }
          continue;
        }
        lastCtrlC = 0;

        if (ev.type === 'ctrl_d') {
          if (line.length === 0 && prevLines.length === 0) {
            finish({ value: '', exit: true });
            return;
          }
          continue;
        }
        if (ev.type === 'esc') {
          popupDismissed = true;
          continue;
        }
        if (ev.type === 'newline') {
          prevLines.push(line.slice(0, cursor));
          line = line.slice(cursor);
          cursor = 0;
          popupDismissed = true;
          continue;
        }
        if (ev.type === 'enter') {
          const hasMore = events
            .slice(evIdx + 1)
            .some((next) => next.type === 'char' || next.type === 'enter' || next.type === 'newline');
          if (hasMore) {
            prevLines.push(line.slice(0, cursor));
            line = line.slice(cursor);
            cursor = 0;
            popupDismissed = true;
            continue;
          }
          if (line.endsWith('\\') && cursor === line.length) {
            prevLines.push(line.slice(0, -1));
            line = '';
            cursor = 0;
            popupDismissed = false;
            continue;
          }
          const popup = computePopup();
          if (popup.kind !== 'none' && popup.items.length > 0) {
            const activeItem = popup.items[popup.cursor]!;
            const typedToken = line.slice(popup.tokenStart, popup.tokenEnd);
            if (popup.kind === 'at' && typedToken !== activeItem.label) {
              applyPopupItem(popup, true);
              continue;
            }
            if (popup.kind === 'slash' && typedToken !== activeItem.label && popup.query.length > 0) {
              applyPopupItem(popup, false);
              continue;
            }
          }
          finish({ value: [...prevLines, line].join('\n') });
          return;
        }
        if (ev.type === 'tab') {
          const popup = computePopup();
          if (popup.kind !== 'none' && popup.items.length > 0) {
            applyPopupItem(popup, true);
          }
          continue;
        }
        if (ev.type === 'up') {
          const popup = computePopup();
          if (popup.kind !== 'none' && popup.items.length > 0) {
            popupCursor = (popup.cursor - 1 + popup.items.length) % popup.items.length;
          } else if (opts.history.length > 0) {
            if (historyIdx === -1) historyDraft = line;
            if (historyIdx < opts.history.length - 1) {
              historyIdx++;
              line = opts.history[opts.history.length - 1 - historyIdx]!;
              cursor = line.length;
              popupDismissed = true;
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
            cursor = line.length;
            popupDismissed = true;
          }
          continue;
        }
        if (ev.type === 'left') { cursor = Math.max(0, cursor - 1); continue; }
        if (ev.type === 'right') { cursor = Math.min(line.length, cursor + 1); continue; }
        if (ev.type === 'home') { cursor = 0; continue; }
        if (ev.type === 'end') { cursor = line.length; continue; }
        if (ev.type === 'ctrl_u') { line = line.slice(cursor); cursor = 0; popupDismissed = false; continue; }
        if (ev.type === 'ctrl_w') {
          const left = line.slice(0, cursor).replace(/\s+$/, '').replace(/\S+$/, '');
          line = `${left}${line.slice(cursor)}`;
          cursor = left.length;
          popupDismissed = false;
          continue;
        }
        if (ev.type === 'backspace') {
          if (cursor > 0) {
            const before = Array.from(line.slice(0, cursor));
            before.pop();
            const kept = before.join('');
            line = `${kept}${line.slice(cursor)}`;
            cursor = kept.length;
          } else if (prevLines.length > 0) {
            const prev = prevLines.pop()!;
            cursor = prev.length;
            line = `${prev}${line}`;
          }
          popupCursor = 0;
          popupDismissed = false;
          continue;
        }
        if (ev.type === 'delete') {
          if (cursor < line.length) {
            const after = Array.from(line.slice(cursor));
            after.shift();
            line = `${line.slice(0, cursor)}${after.join('')}`;
            popupCursor = 0;
            popupDismissed = false;
          }
          continue;
        }
        if (ev.type === 'char') {
          line = `${line.slice(0, cursor)}${ev.value}${line.slice(cursor)}`;
          cursor += ev.value.length;
          popupCursor = 0;
          popupDismissed = false;
        }
      }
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
      finish({ value: '', exit: true });
    }
  });
}
