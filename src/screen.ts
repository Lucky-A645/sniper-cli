import {
  getTermHeight,
  getTermWidth,
  renderActivityPulse,
  renderHeroLines,
  renderPromptDivider,
  renderPromptPrefix,
  renderThinkingLine,
  stripAnsi,
  supportsColor,
  truncateVisible,
  visibleLen,
  wrapVisible,
  type UiTheme,
  type WelcomeInfo,
} from './ui.js';

export const ALT_ENTER = '\x1b[?1049h\x1b[2J\x1b[H';
export const ALT_EXIT = '\x1b[?1049l\x1b[?25h';
export const SYNC_START = '\x1b[?2026h';
export const SYNC_END = '\x1b[?2026l';

const RESET = '\x1b[0m';
const GREY = '\x1b[90m';
const HAIRLINE = '\x1b[38;5;240m';
const OVERLAY_TITLE_DEFAULT = '\x1b[1;97m';
const OVERLAY_TITLE_AMBER = '\x1b[1;33m';
const MAX_TRANSCRIPT_LINES = 4000;
const ACTIVITY_TICK_MS = 100;

export interface ScreenStream {
  write: (s: string) => unknown;
  isTTY?: boolean;
  columns?: number;
  rows?: number;
  on?: (ev: string, fn: () => void) => unknown;
  off?: (ev: string, fn: () => void) => unknown;
  removeListener?: (ev: string, fn: () => void) => unknown;
}

export interface DockState {
  input: string;
  cursor: number;
  prevLines?: string[];
  placeholder?: string;
  popupLines?: string[];
  overlayTitle?: string;
  overlayLines?: string[];
  topPill: string;
  bottomBar: string;
  ctrlCArmed?: boolean;
  secretMask?: boolean;
  promptPrefix?: string;
}

export interface FrameGeometry {
  cols: number;
  rows: number;
  heroStart: 1;
  heroEnd: 5;
  bodyStart: 6;
  bodyEnd: number;
  bodyHeight: number;
  dockStart: number;
  topDividerRow: number;
  inputRow: number;
  botDividerRow: number;
  footerRow: number;
  popupEndRow: number;
  popupStartRow: number;
}

export interface ComposeFrameOptions {
  cols: number;
  rows: number;
  hero: WelcomeInfo;
  transcriptLines: string[];
  scrollOffset: number;
  activityLine?: string;
  dock: DockState;
  theme: UiTheme;
  color: boolean;
}

export interface ComposedFrame {
  ansi: string;
  plainRows: string[];
  geometry: FrameGeometry;
  cursorRow: number;
  cursorCol: number;
  maxScroll: number;
}

export interface FullScreenAppOptions {
  stream?: ScreenStream;
  hero: WelcomeInfo;
  theme?: UiTheme;
  color?: boolean;
  cols?: number;
  rows?: number;
  onResize?: () => void;
}

export function computeGeometry(cols: number, rows: number, popupCount = 0): FrameGeometry {
  const safeCols = Math.max(40, Math.floor(cols));
  const safeRows = Math.max(14, Math.floor(rows));
  const heroStart = 1 as const;
  const heroEnd = 5 as const;
  const bodyStart = 6 as const;
  const dockStart = safeRows - 4;
  const topDividerRow = safeRows - 3;
  const inputRow = safeRows - 2;
  const botDividerRow = safeRows - 1;
  const footerRow = safeRows;
  const bodyEnd = safeRows - 5;
  const bodyHeight = Math.max(0, bodyEnd - bodyStart + 1);
  const safePopup = Math.max(0, Math.floor(popupCount));
  const popupEndRow = safeRows - 4;
  const popupStartRow = safePopup > 0
    ? Math.max(bodyStart, popupEndRow - safePopup + 1)
    : popupEndRow + 1;

  return {
    cols: safeCols,
    rows: safeRows,
    heroStart,
    heroEnd,
    bodyStart,
    bodyEnd,
    bodyHeight,
    dockStart,
    topDividerRow,
    inputRow,
    botDividerRow,
    footerRow,
    popupEndRow,
    popupStartRow,
  };
}

function findActiveLineIndex(lines: string[]): number {
  return lines.findIndex((line) => line.includes('\x1b[48;5;236m') || /^\s*▸/.test(stripAnsi(line)));
}

function sliceWindowAroundActive(lines: string[], maxRows: number, fallback: 'top' | 'bottom'): string[] {
  if (maxRows <= 0 || lines.length === 0) return [];
  if (lines.length <= maxRows) return lines;
  const activeIdx = findActiveLineIndex(lines);
  if (activeIdx >= 0) {
    const start = Math.max(0, Math.min(activeIdx - Math.floor(maxRows / 2), lines.length - maxRows));
    return lines.slice(start, start + maxRows);
  }
  return fallback === 'bottom' ? lines.slice(lines.length - maxRows) : lines.slice(0, maxRows);
}

function styleOverlayTitle(title: string, theme: UiTheme, color: boolean): string {
  if (!color) return title;
  const code = theme === 'amber' ? OVERLAY_TITLE_AMBER : OVERLAY_TITLE_DEFAULT;
  return `${code}${title}${RESET}`;
}

function formatInputRow(
  dock: DockState,
  cols: number,
  useColor: boolean,
  theme: UiTheme,
  overlayFocused: boolean,
): { line: string; cursorCol: number } {
  const rawPrefix = dock.promptPrefix ?? renderPromptPrefix(useColor, theme);
  const prefix = visibleLen(rawPrefix) >= cols
    ? truncateVisible(rawPrefix, Math.max(0, cols - 1))
    : rawPrefix;
  const prefixLen = visibleLen(prefix);
  const avail = Math.max(1, cols - prefixLen);

  if (dock.input === '' && !dock.secretMask && !dock.promptPrefix) {
    if (overlayFocused) {
      return {
        line: useColor ? `${GREY}${stripAnsi(prefix)}${RESET}` : prefix,
        cursorCol: Math.max(1, Math.min(cols, prefixLen + 1)),
      };
    }
    if (dock.placeholder) {
      const ghost = truncateVisible(dock.placeholder, avail);
      const renderedGhost = useColor ? `${GREY}${ghost}${RESET}` : ghost;
      return {
        line: `${prefix}${renderedGhost}`,
        cursorCol: Math.max(1, Math.min(cols, prefixLen + 1)),
      };
    }
  }

  const normalized = dock.secretMask
    ? '*'.repeat(Array.from(dock.input).length)
    : dock.input.replace(/[\r\n]/g, ' ');
  const chars = Array.from(normalized);
  const clampedCursor = Math.max(0, Math.min(Math.floor(dock.cursor), chars.length));
  const viewStart = chars.length < avail || clampedCursor < avail
    ? 0
    : clampedCursor - avail + 1;
  const visibleSlice = chars.slice(viewStart, viewStart + avail).join('');
  const cursorCol = Math.max(1, Math.min(cols, prefixLen + 1 + (clampedCursor - viewStart)));

  return {
    line: `${prefix}${visibleSlice}`,
    cursorCol,
  };
}

export function composeFrame(opts: ComposeFrameOptions): ComposedFrame {
  const popupInput = opts.dock.popupLines ?? [];
  const geometry = computeGeometry(opts.cols, opts.rows, popupInput.length);
  const {
    cols,
    rows,
    bodyStart,
    bodyEnd,
    bodyHeight,
    dockStart,
    topDividerRow,
    inputRow,
    botDividerRow,
    footerRow,
    popupStartRow,
    popupEndRow,
  } = geometry;

  const useColor = supportsColor(opts.color) && opts.theme !== 'minimal';
  const overlayFocused = Boolean(opts.dock.overlayLines && !opts.dock.promptPrefix && !opts.dock.secretMask);
  const rendered: string[] = new Array<string>(rows).fill('');
  const setRow = (row1Based: number, content: string): void => {
    if (row1Based < 1 || row1Based > rows) return;
    rendered[row1Based - 1] = truncateVisible(content, cols);
  };

  const heroLines = renderHeroLines({
    ...opts.hero,
    width: cols,
    color: useColor,
    theme: opts.theme,
  });
  for (let i = 0; i < 3; i++) {
    setRow(i + 1, heroLines[i] ?? '');
  }
  setRow(4, '');
  setRow(5, '');

  let maxScroll = 0;

  if (opts.dock.overlayLines !== undefined && bodyHeight > 0) {
    const border = (s: string): string => (useColor ? `${HAIRLINE}${s}${RESET}` : s);
    const titleRaw = opts.dock.overlayTitle?.trim() ?? '';
    const topBorder = titleRaw
      ? (() => {
          const clean = truncateVisible(titleRaw, Math.max(1, cols - 6));
          const fill = Math.max(1, cols - 5 - visibleLen(clean));
          return `${border('╭─')} ${styleOverlayTitle(clean, opts.theme, useColor)} ${border(`${'─'.repeat(fill)}╮`)}`;
        })()
      : border(`╭${'─'.repeat(Math.max(0, cols - 2))}╮`);
    setRow(bodyStart, topBorder);

    if (bodyHeight >= 2) {
      const innerWidth = Math.max(1, cols - 4);
      const innerHeight = Math.max(0, bodyHeight - 2);
      const wrappedBody = opts.dock.overlayLines.flatMap((line) => wrapVisible(line, innerWidth));
      let visibleBody: string[];
      if (innerHeight <= 0 || wrappedBody.length === 0) {
        visibleBody = [];
      } else if (wrappedBody.length <= innerHeight) {
        visibleBody = wrappedBody;
      } else if (/^(?:Search|Filter):/i.test(stripAnsi(wrappedBody[0] ?? '').trim()) && innerHeight >= 2) {
        visibleBody = [wrappedBody[0]!, ...sliceWindowAroundActive(wrappedBody.slice(1), innerHeight - 1, 'top')];
      } else {
        visibleBody = sliceWindowAroundActive(wrappedBody, innerHeight, 'bottom');
      }
      for (let i = 0; i < visibleBody.length; i++) {
        const line = visibleBody[i] ?? '';
        const pad = ' '.repeat(Math.max(0, innerWidth - visibleLen(line)));
        setRow(bodyStart + 1 + i, `${border('│')} ${line}${pad} ${border('│')}`);
      }
      setRow(bodyStart + 1 + visibleBody.length, border(`╰${'─'.repeat(Math.max(0, cols - 2))}╯`));
    }
  } else if (bodyHeight > 0) {
    const prevSource = popupInput.length === 0 && opts.dock.prevLines && opts.dock.prevLines.length > 0
      ? opts.dock.prevLines
      : [];
    const wrappedPrev = prevSource.flatMap((line) =>
      wrapVisible(line, Math.max(1, cols - 2)).map((part) => (
        useColor ? `${GREY}  ${part}${RESET}` : `  ${part}`
      )),
    );
    const prevRows = bodyHeight >= 2 && wrappedPrev.length > 0
      ? wrappedPrev.slice(-Math.min(wrappedPrev.length, bodyHeight - 1))
      : [];
    const transcriptBudget = Math.max(0, bodyHeight - prevRows.length);

    const wrappedTranscript = opts.transcriptLines.flatMap((line) => wrapVisible(line, cols));
    if (opts.activityLine && opts.activityLine.length > 0) {
      wrappedTranscript.push(...wrapVisible(opts.activityLine, cols));
    }

    maxScroll = Math.max(0, wrappedTranscript.length - transcriptBudget);
    const clampScroll = Math.max(0, Math.min(Math.floor(opts.scrollOffset), maxScroll));
    const start = Math.max(0, wrappedTranscript.length - transcriptBudget - clampScroll);
    const visibleTranscript = wrappedTranscript.slice(start, start + transcriptBudget);

    for (let i = 0; i < visibleTranscript.length; i++) {
      setRow(bodyStart + i, visibleTranscript[i] ?? '');
    }

    if (clampScroll > 0 && transcriptBudget > 0) {
      const badgePlain = `↑ ${clampScroll}`;
      const topRowContent = rendered[bodyStart - 1] ?? '';
      const gap = cols - visibleLen(topRowContent) - visibleLen(badgePlain);
      if (gap >= 2) {
        const badge = useColor ? `${GREY}${badgePlain}${RESET}` : badgePlain;
        setRow(bodyStart, `${topRowContent}${' '.repeat(gap)}${badge}`);
      }
    }

    for (let i = 0; i < prevRows.length; i++) {
      setRow(bodyEnd - prevRows.length + 1 + i, prevRows[i] ?? '');
    }
  }

  const pill = truncateVisible(opts.dock.topPill, cols);
  const pillPad = Math.max(0, cols - visibleLen(pill));
  setRow(dockStart, `${' '.repeat(pillPad)}${pill}`);

  if (popupInput.length > 0 && popupStartRow <= popupEndRow) {
    const popupCapacity = popupEndRow - popupStartRow + 1;
    const visiblePopup = sliceWindowAroundActive(popupInput, popupCapacity, 'top');
    const startRow = popupEndRow - visiblePopup.length + 1;
    for (let i = 0; i < visiblePopup.length; i++) {
      setRow(startRow + i, visiblePopup[i] ?? '');
    }
  }

  const divider = renderPromptDivider(cols, useColor, opts.theme);
  setRow(topDividerRow, divider);

  const inputFormatted = formatInputRow(opts.dock, cols, useColor, opts.theme, overlayFocused);
  setRow(inputRow, inputFormatted.line);

  setRow(botDividerRow, divider);

  if (opts.dock.ctrlCArmed) {
    const warn = truncateVisible('  press Ctrl+C again to exit', cols);
    setRow(footerRow, useColor ? `${GREY}${warn}${RESET}` : warn);
  } else if (overlayFocused) {
    const navHint = truncateVisible('  up/down move · type filter · enter select · esc close', cols);
    setRow(footerRow, useColor ? `${GREY}${navHint}${RESET}` : navHint);
  } else {
    const bar = opts.dock.bottomBar;
    const barPlain = stripAnsi(bar);
    setRow(footerRow, barPlain.length > 0 && !barPlain.startsWith('  ') ? `  ${bar}` : bar);
  }

  const plainRows = rendered.map((line) => stripAnsi(line));
  const cursorRow = inputRow;
  const cursorCol = inputFormatted.cursorCol;

  const parts: string[] = [SYNC_START];
  for (let r = 0; r < rows; r++) {
    parts.push(`\x1b[${r + 1};1H\x1b[2K${rendered[r] ?? ''}`);
  }
  const cursorVis = overlayFocused ? '\x1b[?25l' : '\x1b[?25h';
  parts.push(`\x1b[${cursorRow};${cursorCol}H${cursorVis}${SYNC_END}`);

  return {
    ansi: parts.join(''),
    plainRows,
    geometry,
    cursorRow,
    cursorCol,
    maxScroll,
  };
}

export class FullScreenApp {
  private readonly stream: ScreenStream;
  private hero: WelcomeInfo;
  private theme: UiTheme;
  private readonly colorOverride?: boolean;
  private readonly colsOverride?: number;
  private readonly rowsOverride?: number;
  private readonly onResizeCb?: () => void;

  private active = false;
  private altEntered = false;
  private transcriptLines: string[] = [];
  private scrollOffset = 0;
  private streamLineOpen = false;
  private thinkingLineIdx: number | null = null;
  private thinkingText = '';

  private activityText: string | null = null;
  private activityTokens: number | undefined = undefined;
  private activityStartedAt = 0;
  private activityFrame = 0;
  private activityTimer: NodeJS.Timeout | undefined = undefined;

  private dock: DockState = {
    input: '',
    cursor: 0,
    topPill: '',
    bottomBar: '',
  };
  private lastPlainRows: string[] = [];

  private resizeListener: (() => void) | undefined = undefined;
  private exitListener: (() => void) | undefined = undefined;
  private sigtermListener: (() => void) | undefined = undefined;

  constructor(opts: FullScreenAppOptions) {
    this.stream = opts.stream ?? process.stdout;
    this.theme = opts.theme ?? opts.hero.theme ?? 'sniper';
    this.hero = { ...opts.hero, theme: this.theme };
    this.colorOverride = opts.color;
    this.colsOverride = opts.cols;
    this.rowsOverride = opts.rows;
    this.onResizeCb = opts.onResize;
  }

  private isColorEnabled(): boolean {
    return supportsColor(this.colorOverride ?? this.hero.color) && this.theme !== 'minimal';
  }

  private trimTranscript(): void {
    const overflow = this.transcriptLines.length - MAX_TRANSCRIPT_LINES;
    if (overflow <= 0) return;
    this.transcriptLines.splice(0, overflow);
    if (this.thinkingLineIdx !== null) {
      const shifted = this.thinkingLineIdx - overflow;
      this.thinkingLineIdx = shifted >= 0 ? shifted : null;
    }
  }

  private collapseThinkingLine(): void {
    if (this.thinkingLineIdx !== null && this.thinkingLineIdx < this.transcriptLines.length) {
      this.transcriptLines.splice(this.thinkingLineIdx, 1);
    }
    this.thinkingLineIdx = null;
    this.thinkingText = '';
  }

  private buildActivityLine(cols: number, useColor: boolean): string | undefined {
    if (this.activityText === null) return undefined;
    return renderActivityPulse({
      frame: this.activityFrame,
      text: this.activityText,
      elapsedMs: Math.max(0, Date.now() - this.activityStartedAt),
      tokensUsed: this.activityTokens,
      width: cols,
      color: useColor,
      theme: this.theme,
    });
  }

  private computeCurrentFrame(): ComposedFrame {
    const { cols, rows } = this.getSize();
    const useColor = this.isColorEnabled();
    const activityLine = this.buildActivityLine(cols, useColor);
    return composeFrame({
      cols,
      rows,
      hero: this.hero,
      transcriptLines: this.transcriptLines,
      scrollOffset: this.scrollOffset,
      activityLine,
      dock: this.dock,
      theme: this.theme,
      color: useColor,
    });
  }

  private startActivityTimer(): void {
    if (this.activityTimer || !this.active || !this.altEntered) return;
    this.activityTimer = setInterval(() => {
      this.activityFrame++;
      this.render();
    }, ACTIVITY_TICK_MS);
    this.activityTimer.unref();
  }

  private stopActivityTimer(): void {
    if (this.activityTimer) {
      clearInterval(this.activityTimer);
      this.activityTimer = undefined;
    }
  }

  private detachListeners(): void {
    if (this.resizeListener) {
      if (typeof this.stream.off === 'function') {
        this.stream.off('resize', this.resizeListener);
      } else if (typeof this.stream.removeListener === 'function') {
        this.stream.removeListener('resize', this.resizeListener);
      }
      this.resizeListener = undefined;
    }
    if (this.exitListener) {
      process.removeListener('exit', this.exitListener);
      this.exitListener = undefined;
    }
    if (this.sigtermListener) {
      process.removeListener('SIGTERM', this.sigtermListener);
      this.sigtermListener = undefined;
    }
  }

  enter(): void {
    if (this.active) return;
    this.active = true;

    if (Boolean(this.stream.isTTY) && this.isColorEnabled()) {
      this.stream.write(ALT_ENTER);
      this.altEntered = true;
    }

    if (typeof this.stream.on === 'function') {
      this.resizeListener = (): void => {
        if (!this.active) return;
        this.render();
        this.onResizeCb?.();
      };
      this.stream.on('resize', this.resizeListener);
    }

    this.exitListener = (): void => {
      this.exit();
    };
    this.sigtermListener = (): void => {
      this.exit();
      process.exit(143);
    };
    process.on('exit', this.exitListener);
    process.on('SIGTERM', this.sigtermListener);

    if (this.activityText !== null) {
      this.startActivityTimer();
    }
    this.render();
  }

  exit(): void {
    if (
      !this.active
      && !this.altEntered
      && !this.activityTimer
      && !this.resizeListener
      && !this.exitListener
      && !this.sigtermListener
    ) {
      return;
    }
    this.active = false;
    try {
      if (this.altEntered) {
        this.altEntered = false;
        this.stream.write(ALT_EXIT);
      }
    } finally {
      this.stopActivityTimer();
      this.detachListeners();
    }
  }

  isActive(): boolean {
    return this.active;
  }

  getSize(): { cols: number; rows: number } {
    const rawCols = this.colsOverride ?? (this.stream.columns && this.stream.columns > 0 ? this.stream.columns : getTermWidth());
    const rawRows = this.rowsOverride ?? (this.stream.rows && this.stream.rows > 0 ? this.stream.rows : getTermHeight());
    return {
      cols: Math.max(40, Math.floor(rawCols)),
      rows: Math.max(14, Math.floor(rawRows)),
    };
  }

  setTheme(theme: UiTheme): void {
    this.theme = theme;
    this.hero = { ...this.hero, theme };
    if (this.active) {
      const shouldAlt = Boolean(this.stream.isTTY) && supportsColor(this.colorOverride ?? this.hero.color);
      if (!shouldAlt && this.altEntered) {
        this.altEntered = false;
        this.stopActivityTimer();
        this.stream.write(ALT_EXIT);
      } else if (shouldAlt && !this.altEntered) {
        this.altEntered = true;
        this.stream.write(ALT_ENTER);
        if (this.activityText !== null && this.theme !== 'minimal') {
          this.startActivityTimer();
        }
      } else if (this.theme === 'minimal') {
        this.stopActivityTimer();
      }
      this.render();
    }
  }

  setHero(info: WelcomeInfo): void {
    this.hero = { ...info, theme: info.theme ?? this.theme };
    if (this.active) this.render();
  }

  updateHero(patch: Partial<WelcomeInfo>): void {
    this.hero = { ...this.hero, ...patch };
    if (patch.theme !== undefined) this.theme = patch.theme;
    if (this.active) this.render();
  }

  appendLine(text: string): void {
    this.appendBlock(text);
  }

  appendBlock(text: string): void {
    this.streamLineOpen = false;
    const lines = text.split(/\r?\n/);
    for (const line of lines) {
      this.transcriptLines.push(line);
    }
    this.trimTranscript();
    this.scrollOffset = 0;
    if (this.active) this.render();
  }

  startStreamBlock(): void {
    this.streamLineOpen = false;
    this.thinkingLineIdx = null;
    this.thinkingText = '';
    this.scrollOffset = 0;
    if (this.active) this.render();
  }

  appendStreamChunk(chunk: string): void {
    if (!chunk) return;
    this.collapseThinkingLine();
    const normalized = chunk.replace(/\r\n/g, '\n').replace(/\r/g, '\n');
    const parts = normalized.split('\n');
    const firstPart = parts[0] ?? '';

    if (!this.streamLineOpen || this.transcriptLines.length === 0) {
      this.transcriptLines.push(firstPart);
      this.streamLineOpen = true;
    } else {
      const lastIdx = this.transcriptLines.length - 1;
      const prev = this.transcriptLines[lastIdx] ?? '';
      this.transcriptLines[lastIdx] = `${prev}${firstPart}`;
    }

    for (let i = 1; i < parts.length; i++) {
      this.transcriptLines.push(parts[i] ?? '');
    }

    this.trimTranscript();
    this.scrollOffset = 0;
    if (this.active) this.render();
  }

  appendThinkingChunk(chunk: string): void {
    this.thinkingText += chunk;
    const clean = this.thinkingText.replace(/\s+/g, ' ').trim();
    const cleanChars = Array.from(clean);
    const { cols } = this.getSize();
    const maxSnippet = Math.max(8, cols - 16);
    const snippet = cleanChars.length > maxSnippet
      ? `…${cleanChars.slice(-(maxSnippet - 1)).join('')}`
      : clean;
    const label = snippet ? `Thinking… ${snippet}` : 'Thinking…';
    const line = renderThinkingLine(label, {
      color: this.isColorEnabled(),
      theme: this.theme,
      width: cols,
    });

    if (this.thinkingLineIdx === null || this.thinkingLineIdx >= this.transcriptLines.length) {
      this.thinkingLineIdx = this.transcriptLines.length;
      this.transcriptLines.push(line);
      this.trimTranscript();
    } else {
      this.transcriptLines[this.thinkingLineIdx] = line;
    }

    this.scrollOffset = 0;
    if (this.active) this.render();
  }

  endStreamBlock(): void {
    this.collapseThinkingLine();
    this.streamLineOpen = false;
    if (this.active) this.render();
  }

  setActivity(text: string | null, tokensUsed?: number): void {
    if (text === null || text === '') {
      this.activityText = null;
      this.activityTokens = undefined;
      this.stopActivityTimer();
      if (this.active) this.render();
      return;
    }

    const wasRunning = this.activityText !== null;
    this.activityText = text;
    if (tokensUsed !== undefined) {
      this.activityTokens = Math.max(0, Math.floor(tokensUsed));
    } else if (!wasRunning) {
      this.activityTokens = undefined;
    }

    if (!wasRunning) {
      this.activityStartedAt = Date.now();
      this.activityFrame = 0;
    }

    this.startActivityTimer();
    if (this.active) this.render();
  }

  setDock(dock: DockState): void {
    this.dock = { ...dock };
    if (this.active) this.render();
  }

  setOverlay(title: string, lines: string[]): void {
    this.dock = {
      ...this.dock,
      overlayTitle: title,
      overlayLines: [...lines],
    };
    if (this.active) this.render();
  }

  clearOverlay(): void {
    const next: DockState = { ...this.dock };
    delete next.overlayTitle;
    delete next.overlayLines;
    this.dock = next;
    if (this.active) this.render();
  }

  clearTranscript(): void {
    this.transcriptLines = [];
    this.scrollOffset = 0;
    this.streamLineOpen = false;
    this.thinkingLineIdx = null;
    this.thinkingText = '';
    if (this.active) this.render();
  }

  scrollBy(deltaLines: number): void {
    const frame = this.computeCurrentFrame();
    const delta = Math.trunc(deltaLines);
    this.scrollOffset = Math.max(0, Math.min(this.scrollOffset + delta, frame.maxScroll));
    if (this.active) this.render();
  }

  scrollToBottom(): void {
    this.scrollOffset = 0;
    if (this.active) this.render();
  }

  async playBootBlink(durationMs = 350): Promise<void> {
    if (!this.active || !this.altEntered || this.theme === 'minimal' || !this.isColorEnabled()) {
      this.hero = { ...this.hero, eyes: 'open' };
      if (this.active) this.render();
      return;
    }

    const total = Math.max(0, durationMs);
    const wait = (ms: number): Promise<void> =>
      ms > 0 ? new Promise((resolve) => { setTimeout(resolve, ms); }) : Promise.resolve();

    this.hero = { ...this.hero, eyes: 'open' };
    this.render();
    await wait(Math.round(total * 0.42));
    if (!this.active) return;

    this.hero = { ...this.hero, eyes: 'blink' };
    this.render();
    await wait(Math.round(total * 0.32));
    if (!this.active) return;

    this.hero = { ...this.hero, eyes: 'open' };
    this.render();
    await wait(Math.round(total * 0.26));
  }

  render(): void {
    const frame = this.computeCurrentFrame();
    this.scrollOffset = Math.max(0, Math.min(this.scrollOffset, frame.maxScroll));
    this.lastPlainRows = frame.plainRows;
    if (this.active && this.altEntered) {
      this.stream.write(frame.ansi);
    }
  }

  getLastPlainRows(): string[] {
    return [...this.lastPlainRows];
  }
}
