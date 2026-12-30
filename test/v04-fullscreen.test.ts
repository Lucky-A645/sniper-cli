import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { EventEmitter } from 'node:events';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { after, describe, it } from 'node:test';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { scanProjectZeroToken } from '../src/bouncer.js';
import { runCli, type CliIO } from '../src/index.js';
import {
  MODE_CYCLE,
  SessionInput,
  cycleMode,
  getPopupState,
  renderPopupLines,
  type PromptInputState,
  type SessionInputStream,
} from '../src/input.js';
import {
  ALT_ENTER,
  ALT_EXIT,
  FullScreenApp,
  composeFrame,
  computeGeometry,
  type ScreenStream,
} from '../src/screen.js';
import {
  formatDockHintLine,
  formatMenuLines,
  playBootReveal,
  renderActivityPulse,
  renderHeroLines,
  renderPromptPrefix,
  renderThinkingLine,
  renderWelcomeCard,
  stripAnsi,
  visibleLen,
  type WelcomeInfo,
} from '../src/ui.js';
import { PRESET_PROVIDERS, saveConfig, type SniperConfig } from '../src/vault.js';

const tempDirs: string[] = [];

async function makeTempDir(prefix = 'sniper-qa-v04-'): Promise<string> {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

function getRepoRoot(): string {
  const here = path.dirname(fileURLToPath(import.meta.url));
  const candidate = path.resolve(here, '..');
  return path.basename(candidate) === 'dist' ? path.resolve(candidate, '..') : candidate;
}

function makeConfig(overrides: Partial<SniperConfig> = {}): SniperConfig {
  return {
    version: 1,
    mode: 'auto',
    maxRetries: 2,
    maxTokensBudget: 6000,
    providers: [{
      id: 'mock',
      name: 'Mock',
      baseUrl: 'https://mock.example.test/v1',
      apiKey: 'sk-V04MockSecret7777',
      model: 'mock-model',
      priority: 1,
      enabled: true,
    }],
    ...overrides,
  };
}

function makeIO(answers: string[], isTTY = false): { io: CliIO; out: string[]; err: string[] } {
  const queue = [...answers];
  const out: string[] = [];
  const err: string[] = [];
  const io: CliIO = {
    ask: async () => queue.shift() ?? '',
    print: (t) => out.push(t),
    error: (t) => err.push(t),
    isTTY,
  };
  return { io, out, err };
}

class FakeTtyInput extends EventEmitter implements SessionInputStream {
  isTTY = true;
  isRaw = false;
  readableEncoding: BufferEncoding | null = null;
  resumeCalls = 0;
  pauseCalls = 0;
  rawModeHistory: boolean[] = [];

  setEncoding(enc: BufferEncoding): void {
    this.readableEncoding = enc;
  }

  setRawMode(mode: boolean): void {
    this.isRaw = mode;
    this.rawModeHistory.push(mode);
  }

  resume(): void {
    this.resumeCalls++;
  }

  pause(): void {
    this.pauseCalls++;
  }

  send(chunk: string): void {
    this.emit('data', chunk);
  }
}

class FakeScreenStream extends EventEmitter implements ScreenStream {
  isTTY = true;
  columns: number;
  rows: number;
  writes: string[] = [];

  constructor(cols = 80, rows = 24) {
    super();
    this.columns = cols;
    this.rows = rows;
  }

  write(s: string): void {
    this.writes.push(s);
  }

  joined(): string {
    return this.writes.join('');
  }
}

function makeWelcome(overrides: Partial<WelcomeInfo> = {}): WelcomeInfo {
  return {
    version: '0.4.1',
    mode: 'auto',
    cwd: '/home/dev/deeply/nested/workspace/super-long-repository-folder-name',
    ...overrides,
  };
}

after(async () => {
  await Promise.all(tempDirs.splice(0).map((d) => fs.rm(d, { recursive: true, force: true })));
});

describe('v0.4.1 Anti-Immediate-Exit & SessionInput Lifecycle', () => {
  it('completes playBootReveal cleanly in a child node process with zero stdin listeners', () => {
    const uiDistPath = path.join(getRepoRoot(), 'dist', 'src', 'ui.js');
    const uiUrl = pathToFileURL(uiDistPath).href;
    const script = [
      `import { playBootReveal } from ${JSON.stringify(uiUrl)};`,
      'const chunks = [];',
      'const fakeTty = { isTTY: true, write: (s) => chunks.push(s) };',
      "await playBootReveal({ version: '0.4.1', mode: 'auto', cwd: '/repo', width: 42, color: true, theme: 'sniper' }, { stream: fakeTty, durationMs: 80 });",
      "const out = chunks.join('');",
      "console.log('OPEN=' + out.includes('█ ▄ ▄ █'));",
      "console.log('BLINK=' + out.includes('█ ─── █'));",
      "console.log('SENTINEL=BOOT_REVEAL_OK');",
    ].join('\n');

    const res = spawnSync(process.execPath, ['--input-type=module', '-e', script], {
      encoding: 'utf8',
      timeout: 5000,
    });
    assert.equal(res.status, 0, `stderr: ${res.stderr}`);
    assert.ok(res.stdout.includes('OPEN=true'));
    assert.ok(res.stdout.includes('BLINK=true'));
    assert.ok(res.stdout.includes('SENTINEL=BOOT_REVEAL_OK'));
  });

  it('keeps SessionInput alive without calling pause() across prompt, overlays, secret input, and next prompt', async () => {
    const tty = new FakeTtyInput();
    const session = new SessionInput({ stdin: tty });
    const slashCmds = [
      { name: '/help', description: 'Show help' },
      { name: '/model', description: 'Switch active model' },
      { name: '/mode', description: 'Switch execution mode' },
    ];

    const promptStates: PromptInputState[] = [];
    let shiftTabs = 0;
    const scrolls: number[] = [];

    const firstPrompt = session.readPrompt({
      commands: slashCmds,
      getFiles: () => ['src/screen.ts', 'src/input.ts'],
      history: ['prev cmd'],
      onState: (st) => promptStates.push(st),
      onShiftTab: () => { shiftTabs++; },
      onScroll: (delta) => scrolls.push(delta),
    });

    tty.send('/m');
    const afterSlash = promptStates[promptStates.length - 1];
    assert.ok(afterSlash);
    assert.equal(afterSlash.popup.kind, 'slash');
    assert.ok(afterSlash.popup.items.some((i) => i.label === '/model'));
    assert.ok(afterSlash.popup.items.some((i) => i.label === '/mode'));

    // Shift+Tab must trigger callback without losing typed draft.
    tty.send('\x1b[Z');
    assert.equal(shiftTabs, 1);
    assert.equal(promptStates[promptStates.length - 1]?.line, '/m');

    // Clear line so popup closes, then verify PageUp/PageDown scroll callbacks.
    tty.send('\x15');
    tty.send('\x1b[5~');
    tty.send('\x1b[6~');
    assert.deepEqual(scrolls, [8, -8]);

    tty.send('hello world\r');
    const firstRes = await firstPrompt;
    assert.equal(firstRes.value, 'hello world');
    assert.equal(tty.pauseCalls, 0);

    // Select overlay must keep stream open.
    const selectPromise = session.selectOverlay({
      title: 'Pick provider',
      options: [
        { value: 'alpha', label: 'Alpha' },
        { value: 'beta', label: 'Beta' },
      ],
      onRender: () => {},
      width: 60,
      color: true,
      theme: 'sniper',
    });
    tty.send('\x1b[B\r');
    assert.equal(await selectPromise, 'beta');
    assert.equal(tty.pauseCalls, 0);

    // Confirm overlay must keep stream open.
    const confirmPromise = session.confirmOverlay({
      prompt: 'Allow action?',
      detailLines: ['echo ok'],
      defaultAllow: false,
      onRender: () => {},
      width: 60,
      color: true,
      theme: 'sniper',
    });
    tty.send('\t\r');
    assert.equal(await confirmPromise, true);
    assert.equal(tty.pauseCalls, 0);

    // Secret askLine must mask rendered characters and never echo raw secret text.
    const renderedSecrets: string[] = [];
    const secretPromise = session.askLine({
      prompt: 'API key: ',
      secret: true,
      onRender: (_p, value, secret) => {
        assert.equal(secret, true);
        renderedSecrets.push(value);
      },
    });
    const secretVal = 'sk-TopSecret123';
    for (const ch of secretVal) tty.send(ch);
    tty.send('\r');
    assert.equal(await secretPromise, secretVal);
    for (const seen of renderedSecrets) {
      assert.match(seen, /^\**$/);
      assert.ok(!seen.includes('s') && !seen.includes('Secret'));
    }
    assert.equal(tty.pauseCalls, 0);

    // Second prompt verifies active abort routing for Ctrl+C and clean Ctrl+D exit.
    let abortHits = 0;
    const secondPrompt = session.readPrompt({
      commands: slashCmds,
      getFiles: () => [],
      history: [],
      onState: () => {},
    });
    session.setActiveAbort(() => { abortHits++; });
    tty.send('\x03');
    assert.equal(abortHits, 1);
    assert.equal(tty.pauseCalls, 0);

    session.setActiveAbort(null);
    tty.send('\x04');
    const secondRes = await secondPrompt;
    assert.equal(secondRes.exit, true);
    assert.equal(tty.pauseCalls, 0);

    // Only dispose() pauses stdin and restores raw mode.
    session.dispose();
    assert.equal(tty.pauseCalls, 1);
    assert.equal(tty.isRaw, false);
  });

  it('cycles modes in exact order and handles FullScreenApp enter/exit idempotently', () => {
    assert.deepEqual([...MODE_CYCLE], ['auto', 'fast', 'loop', 'orchestrator', 'plan']);
    const visited: string[] = [];
    let cur = 'auto';
    for (let i = 0; i < MODE_CYCLE.length; i++) {
      cur = cycleMode(cur);
      visited.push(cur);
    }
    assert.deepEqual(visited, ['fast', 'loop', 'orchestrator', 'plan', 'auto']);

    const stream = new FakeScreenStream(80, 24);
    const app = new FullScreenApp({
      stream,
      hero: makeWelcome(),
      theme: 'sniper',
      color: true,
    });
    app.enter();
    app.enter();
    assert.equal(stream.joined().split(ALT_ENTER).length - 1, 1);
    assert.equal(app.isActive(), true);

    app.exit();
    app.exit();
    assert.equal(stream.joined().split(ALT_EXIT).length - 1, 1);
    assert.equal(app.isActive(), false);
  });

  it('masks secret text inside composeFrame when secretMask is true', () => {
    const rawSecret = 'sk-SecretInDock9876';
    const frame = composeFrame({
      cols: 60,
      rows: 20,
      hero: makeWelcome(),
      transcriptLines: ['Ready'],
      scrollOffset: 0,
      dock: {
        input: rawSecret,
        cursor: rawSecret.length,
        secretMask: true,
        promptPrefix: 'Key: ',
        topPill: '• offline · /connect',
        bottomBar: '  || auto mode (shift+tab) · /help',
      },
      theme: 'sniper',
      color: true,
    });
    const inputPlain = frame.plainRows[frame.geometry.inputRow - 1] ?? '';
    assert.ok(!inputPlain.includes(rawSecret));
    assert.ok(!inputPlain.includes('Secret'));
    assert.ok(inputPlain.includes('*'.repeat(rawSecret.length)));
  });

  it('survives in a real Python PTY, opens / popup, cycles to fast on Shift+Tab, and exits cleanly', (t) => {
    const pyCheck = spawnSync('python3', ['--version'], { encoding: 'utf8' });
    if (pyCheck.status !== 0) {
      t.skip('python3 not available for PTY integration test');
      return;
    }

    const entryPath = path.join(getRepoRoot(), 'dist', 'src', 'index.js');
    const pyScript = `
import fcntl, json, os, pty, re, select, shutil, struct, subprocess, tempfile, termios, time

ansi_re = re.compile(r'\\x1b\\[[0-?]*[ -/]*[@-~]')
entry = os.environ['SNIPER_TEST_ENTRY']
tmp_base = tempfile.mkdtemp(prefix='sniper-pty-')
vault_dir = os.path.join(tmp_base, 'vault')
proj_dir = os.path.join(tmp_base, 'proj')
os.makedirs(proj_dir, exist_ok=True)

env = os.environ.copy()
env['SNIPER_HOME'] = vault_dir
env['TERM'] = 'xterm-256color'
env.pop('NO_COLOR', None)

master_fd, slave_fd = pty.openpty()
fcntl.ioctl(slave_fd, termios.TIOCSWINSZ, struct.pack('HHHH', 24, 80, 0, 0))

proc = subprocess.Popen(
    ['node', entry],
    cwd=proj_dir,
    env=env,
    stdin=slave_fd,
    stdout=slave_fd,
    stderr=slave_fd,
    close_fds=True,
)
os.close(slave_fd)

buf = bytearray()
def drain(seconds, stop_on=None):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        rem = max(0.0, deadline - time.monotonic())
        r, _, _ = select.select([master_fd], [], [], min(0.05, rem))
        if r:
            try:
                chunk = os.read(master_fd, 65536)
            except OSError:
                break
            if not chunk:
                break
            buf.extend(chunk)
            if stop_on is not None:
                plain = ansi_re.sub('', buf.decode('utf-8', errors='replace'))
                if stop_on in plain:
                    return True
        elif proc.poll() is not None:
            break
    if stop_on is not None:
        return stop_on in ansi_re.sub('', buf.decode('utf-8', errors='replace'))
    return False

def flush_remaining():
    while True:
        r, _, _ = select.select([master_fd], [], [], 0.05)
        if not r:
            break
        try:
            chunk = os.read(master_fd, 65536)
        except OSError:
            break
        if not chunk:
            break
        buf.extend(chunk)

try:
    drain(0.70)
    alive_after_650ms = proc.poll() is None
    raw_boot = buf.decode('utf-8', errors='replace')
    alt_enter = '\\x1b[?1049h' in raw_boot

    popup_seen = False
    fast_seen = False
    if alive_after_650ms:
        os.write(master_fd, b'/')
        popup_seen = drain(2.0, stop_on='▸ /')

        os.write(master_fd, b'\\x1b[Z')
        fast_seen = drain(2.0, stop_on='|| fast mode (shift+tab)')

        os.write(master_fd, b'\\x1b\\x15')
        drain(0.10)
        os.write(master_fd, b'\\x04')
        drain(2.0)

    exit_code = proc.poll()
    if exit_code is None:
        proc.terminate()
        try:
            exit_code = proc.wait(timeout=2)
        except subprocess.TimeoutExpired:
            proc.kill()
            exit_code = proc.wait(timeout=2)
    flush_remaining()

    raw_final = buf.decode('utf-8', errors='replace')
    alt_exit = '\\x1b[?1049l' in raw_final
    print(json.dumps({
        'altEnter': alt_enter,
        'aliveAfter650ms': alive_after_650ms,
        'popupSeen': popup_seen,
        'fastSeen': fast_seen,
        'altExit': alt_exit,
        'exitCode': exit_code,
    }))
finally:
    try:
        os.close(master_fd)
    except OSError:
        pass
    shutil.rmtree(tmp_base, ignore_errors=True)
`;

    const res = spawnSync('python3', ['-c', pyScript], {
      encoding: 'utf8',
      env: { ...process.env, SNIPER_TEST_ENTRY: entryPath },
      timeout: 12000,
    });
    assert.equal(res.status, 0, `python stderr: ${res.stderr}`);
    const report = JSON.parse(res.stdout.trim()) as {
      altEnter: boolean;
      aliveAfter650ms: boolean;
      popupSeen: boolean;
      fastSeen: boolean;
      altExit: boolean;
      exitCode: number | null;
    };
    assert.equal(report.altEnter, true, 'expected ALT_ENTER in PTY output');
    assert.equal(report.aliveAfter650ms, true, 'process exited prematurely before 650ms');
    assert.equal(report.popupSeen, true, 'expected slash popup after typing /');
    assert.equal(report.fastSeen, true, 'expected fast mode in footer after Shift+Tab');
    assert.equal(report.altExit, true, 'expected ALT_EXIT on exit');
    assert.equal(report.exitCode, 0, 'expected clean exit code 0');
  });
});

describe('v0.4.0 Full-Screen Viewport Geometry (42×18 & 100×30)', () => {
  for (const [cols, rows] of [[42, 18], [100, 30]] as const) {
    it(`pins hero, upward / and @ popups, overlay, and bottom dock strictly inside ${cols}×${rows}`, () => {
      const hero = makeWelcome({
        provider: 'openrouter',
        model: 'very-long-model-identifier-for-responsive-test:free',
        protocol: 'anthropic',
        effort: 'high',
        branch: 'feature/very-long-branch-name-check',
        mode: 'plan',
        mcpCount: 2,
      });
      const hints = formatDockHintLine({
        mode: 'plan',
        effort: 'high',
        connected: true,
        mcpCount: 2,
        width: cols,
        color: true,
        theme: 'sniper',
      });
      const transcript = Array.from(
        { length: 25 },
        (_, i) => `Line ${i + 1}: checking full-screen scrollback rendering with long content across viewport`,
      );

      const slashPopup = getPopupState('/', 1, Array.from({ length: 12 }, (_, i) => ({
        name: `/cmd${i}`,
        description: `Command description ${i} that is intentionally long`,
      })), []);
      const atPopup = getPopupState('@s', 2, [], [
        'src/screen.ts',
        'src/input.ts',
        'src/ui.ts',
        'src/index.ts',
        'src/very/deeply/nested/module/example.ts',
      ]);

      const cases = [
        { label: 'base', popupLines: [] as string[], overlay: false },
        { label: 'slash-popup', popupLines: renderPopupLines(slashPopup, { width: cols, color: true, theme: 'sniper' }), overlay: false },
        { label: 'at-popup', popupLines: renderPopupLines(atPopup, { width: cols, color: true, theme: 'sniper' }), overlay: false },
        { label: 'oversized-slash', popupLines: Array.from({ length: 18 }, (_, i) => `  /cmd${i}`), overlay: false },
        { label: 'overlay', popupLines: [] as string[], overlay: true },
      ];

      for (const item of cases) {
        const geo = computeGeometry(cols, rows, item.popupLines.length);
        assert.equal(geo.heroStart, 1);
        assert.equal(geo.heroEnd, 5);
        assert.equal(geo.dockStart, rows - 4);
        assert.equal(geo.topDividerRow, rows - 3);
        assert.equal(geo.inputRow, rows - 2);
        assert.equal(geo.botDividerRow, rows - 1);
        assert.equal(geo.footerRow, rows);
        assert.equal(geo.popupEndRow, rows - 4);
        if (item.popupLines.length > 0) {
          assert.ok(geo.popupStartRow >= 6, `${item.label}(${cols}×${rows}): popup overlaps hero`);
          assert.ok(geo.popupStartRow <= geo.popupEndRow);
        }

        const frame = composeFrame({
          cols,
          rows,
          hero,
          transcriptLines: transcript,
          scrollOffset: item.overlay ? 0 : 2,
          dock: {
            input: '',
            cursor: 0,
            placeholder: 'Try "fix typecheck errors across all packages"',
            popupLines: item.popupLines,
            ...(item.overlay ? {
              overlayTitle: 'Select provider (A–Z)',
              overlayLines: Array.from({ length: 24 }, (_, i) => `${i === 3 ? '▸ ' : '  '}Provider Option ${i + 1}`),
            } : {}),
            topPill: hints.topPill,
            bottomBar: hints.bottomBar,
          },
          theme: 'sniper',
          color: true,
        });

        assert.equal(frame.plainRows.length, rows);
        for (let r = 0; r < rows; r++) {
          const plain = frame.plainRows[r] ?? '';
          assert.ok(visibleLen(plain) <= cols, `${item.label}(${cols}×${rows}) row ${r + 1} overflowed`);
        }

        // Top hero rows 1..5 must be completely borderless.
        for (let r = 1; r <= 5; r++) {
          assert.ok(!/[╭╮╰╯│]/.test(frame.plainRows[r - 1] ?? ''), `${item.label}(${cols}×${rows}) border leaked on row ${r}`);
        }

        // Bottom dock rows H-3..H stay strictly pinned.
        assert.match(frame.plainRows[rows - 4] ?? '', /^─+$/);
        assert.ok((frame.plainRows[rows - 3] ?? '').includes('  ❯ '));
        assert.match(frame.plainRows[rows - 2] ?? '', /^─+$/);
        if (item.overlay) {
          assert.ok((frame.plainRows[rows - 1] ?? '').includes(
            cols >= 60 ? 'up/down move · type filter · enter select · esc close' : 'up/down move · type filter',
          ));
        } else {
          assert.ok((frame.plainRows[rows - 1] ?? '').includes('|| plan mode (shift+tab)'));
        }

        if (item.popupLines.length > 0) {
          const cap = geo.popupEndRow - geo.popupStartRow + 1;
          const expectedShown = Math.min(cap, item.popupLines.length);
          const firstRow = geo.popupEndRow - expectedShown + 1;
          assert.ok(firstRow >= 6);
          const popupSlice = frame.plainRows.slice(firstRow - 1, geo.popupEndRow);
          assert.equal(popupSlice.length, expectedShown);
          assert.ok(popupSlice.some((line) => line.includes(item.label === 'at-popup' ? '@src/' : '/cmd')));
        }

        if (item.overlay) {
          const bodySlice = frame.plainRows.slice(geo.bodyStart - 1, geo.bodyEnd);
          assert.equal(bodySlice.length, geo.bodyHeight);
          assert.ok(bodySlice[0]?.includes('Select provider'));
          assert.ok(bodySlice.some((line) => line.includes('▸ Provider Option 4')));
        }
      }
    });
  }
});

describe('v0.4.1 Themes & Clean-Pipe Guarantees', () => {
  it('enforces muted sniper terracotta, oled silver-white, amber warm gold, zero cyan, and plain minimal theme', () => {
    const defaultHero = renderWelcomeCard(makeWelcome({ width: 60, color: true }));
    const sniperHero = renderWelcomeCard(makeWelcome({ width: 60, color: true, theme: 'sniper' }));
    assert.ok(defaultHero.includes('\x1b[38;5;173m'), 'default theme must emit muted terracotta');
    assert.ok(!defaultHero.includes('\x1b[38;5;203m') && !defaultHero.includes('\x1b[38;5;214m'));
    assert.ok(sniperHero.includes('\x1b[38;5;173m'));
    assert.ok(!/\x1b\[(?:36|96)m/.test(sniperHero), 'sniper theme must emit zero cyan');

    const oledHero = renderWelcomeCard(makeWelcome({ width: 60, color: true, theme: 'oled' }));
    const oledDock = formatDockHintLine({ mode: 'orchestrator', connected: true, width: 60, color: true, theme: 'oled' });
    assert.ok(oledHero.includes('\x1b[38;5;252m'), 'oled theme must emit silver-white');
    assert.ok(!/\x1b\[(?:36|96)m/.test(`${oledHero}\n${oledDock.topPill}\n${oledDock.bottomBar}`), 'oled theme must emit zero cyan');

    const amberHero = renderWelcomeCard(makeWelcome({ width: 60, color: true, theme: 'amber' }));
    assert.ok(amberHero.includes('\x1b[38;5;179m'), 'amber theme must emit muted warm gold');

    const minHeroLines = renderHeroLines(makeWelcome({ width: 60, color: true, theme: 'minimal' }));
    const minDock = formatDockHintLine({ mode: 'auto', connected: false, width: 60, color: true, theme: 'minimal' });
    const minFrame = composeFrame({
      cols: 60,
      rows: 18,
      hero: makeWelcome({ theme: 'minimal' }),
      transcriptLines: ['plain line'],
      scrollOffset: 0,
      dock: { input: '', cursor: 0, topPill: minDock.topPill, bottomBar: minDock.bottomBar },
      theme: 'minimal',
      color: true,
    });
    const combinedMinimal = [...minHeroLines, minDock.topPill, minDock.bottomBar, ...minFrame.plainRows].join('\n');
    assert.ok(!combinedMinimal.includes('\x1b['), 'minimal theme must emit zero ANSI');
    assert.ok(!/[╭╮╰╯│]/.test(combinedMinimal), 'minimal theme must emit zero box borders');
    assert.equal(stripAnsi(combinedMinimal), combinedMinimal);
  });

  it('keeps -p, --print, and --non-interactive strictly free of alt-screen, mascot, spinner, and ANSI', async () => {
    const base = await makeTempDir();
    const projectRoot = path.join(base, 'proj');
    const vaultDir = path.join(base, 'vault');
    await fs.mkdir(projectRoot, { recursive: true });
    await saveConfig(makeConfig({ mode: 'fast' }), vaultDir, projectRoot);

    for (const args of [['-p', 'status'], ['--print', 'status'], ['--non-interactive']]) {
      const { io, out, err } = makeIO([]);
      const code = await runCli(args, io, {
        vaultDir,
        projectRoot,
        runLoop: async (opts) => ({
          ok: true,
          summary: 'plain output ok',
          steps: 1,
          retriesUsed: 0,
          filesChanged: [],
          testStatus: 'skipped',
          tokensUsed: { prompt: 2, completion: 3, total: 5 },
          checkpoint: {
            id: 'c-v04',
            projectRoot,
            mode: opts.mode,
            task: opts.task,
            step: 1,
            messages: [],
            completedFiles: [],
            tokensUsed: { prompt: 2, completion: 3, total: 5 },
            updatedAt: '',
            status: 'completed',
          },
        }),
      });
      assert.equal(code, 0);
      const joined = [...out, ...err].join('\n');
      assert.ok(!joined.includes('\x1b[?1049h'), `ALT_ENTER leaked for ${args.join(' ')}`);
      assert.ok(!joined.includes('▄▀▀▀▄'), `mascot leaked for ${args.join(' ')}`);
      assert.ok(!/[◐◓◑◒]/.test(joined), `spinner leaked for ${args.join(' ')}`);
      assert.ok(!joined.includes('\x1b['), `ANSI leaked for ${args.join(' ')}`);
    }
  });
});

describe('v0.4.1 Luxury Minimalist Polish & Single-Focus Guarantees', () => {
  const EMOJI_RE = /\p{Extended_Pictographic}|\uFE0F/gu;

  const buildConnectOptions = () => {
    const sorted = [...PRESET_PROVIDERS].sort((a, b) => a.name.localeCompare(b.name, 'en', { sensitivity: 'base' }));
    return [
      ...sorted.map((p) => ({
        value: p.id,
        label: p.name,
        hint: p.protocol !== 'openai' ? p.protocol : p.requiresKey ? 'API key' : 'local',
      })),
      { value: '__custom__', label: 'Custom Provider', hint: 'OpenAI / Anthropic / Gemini' },
    ];
  };

  it('emits zero emojis across rendered UI frames and raw UI source files', async () => {
    const themes = ['sniper', 'oled', 'amber', 'minimal'] as const;
    const modes = ['auto', 'fast', 'loop', 'orchestrator', 'plan'] as const;
    const samples: string[] = [];

    for (const theme of themes) {
      for (const eyes of ['open', 'blink', 'happy'] as const) {
        samples.push(renderWelcomeCard(makeWelcome({ width: 42, color: true, theme, eyes })));
        samples.push(renderWelcomeCard(makeWelcome({
          width: 80, color: true, theme, eyes, provider: 'anthropic', model: 'claude-sonnet-4', protocol: 'anthropic', effort: 'high', branch: 'main', mcpCount: 2,
        })));
      }
      for (const mode of modes) {
        const dock = formatDockHintLine({ mode, effort: 'high', connected: mode !== 'auto', width: 80, color: true, theme });
        samples.push(dock.topPill, dock.bottomBar);
      }
      const thinking = renderThinkingLine('Checking edge cases', { width: 60, color: true, theme });
      assert.ok(stripAnsi(thinking).startsWith('... '), `thinking prefix must be "... " for ${theme}`);
      samples.push(thinking);

      const prefix = renderPromptPrefix(true, theme);
      assert.equal(stripAnsi(prefix), '  ❯ ', `prompt prefix must have 2-space left gutter for ${theme}`);
      samples.push(prefix);

      for (let f = 0; f < 4; f++) {
        samples.push(renderActivityPulse({ frame: f, text: 'Working', elapsedMs: 1200, tokensUsed: 250, width: 60, color: true, theme }));
      }
      const popup = getPopupState('/m', 2, [
        { name: '/mode', description: 'Switch mode' },
        { name: '/model', description: 'Switch model' },
      ], []);
      samples.push(...renderPopupLines(popup, { width: 60, color: true, theme }));

      const menuLines = formatMenuLines('Connect a provider (A-Z)', buildConnectOptions(), { cursor: 0, query: '', pageSize: 10 }, { color: true, width: 38, theme, omitTitle: true });
      const dock = formatDockHintLine({ mode: 'auto', connected: false, width: 42, color: true, theme });
      const overlayFrame = composeFrame({
        cols: 42, rows: 20, hero: makeWelcome({ theme }), transcriptLines: [], scrollOffset: 0,
        dock: { input: '', cursor: 0, placeholder: 'Try "fix typecheck errors"', overlayTitle: 'Connect a provider (A-Z)', overlayLines: menuLines, topPill: dock.topPill, bottomBar: dock.bottomBar },
        theme, color: true,
      });
      samples.push(...menuLines, overlayFrame.ansi, ...overlayFrame.plainRows);
    }

    for (const s of samples) {
      assert.deepEqual(s.match(EMOJI_RE) ?? [], [], `unexpected emoji in rendered output: ${JSON.stringify(stripAnsi(s))}`);
    }

    const repoRoot = getRepoRoot();
    for (const rel of ['src/ui.ts', 'src/screen.ts', 'src/input.ts', 'src/index.ts']) {
      const content = await fs.readFile(path.join(repoRoot, rel), 'utf8');
      assert.deepEqual(content.match(EMOJI_RE) ?? [], [], `unexpected emoji in ${rel}`);
    }
  });

  it('renders /connect overlay title strictly once in the hairline panel border', async () => {
    const tty = new FakeTtyInput();
    const session = new SessionInput({ stdin: tty });
    const stream = new FakeScreenStream(42, 20);
    const dock = formatDockHintLine({ mode: 'auto', connected: false, width: 42, color: true, theme: 'sniper' });
    const app = new FullScreenApp({ stream, hero: makeWelcome(), theme: 'sniper', color: true, cols: 42, rows: 20 });
    app.enter();
    app.setDock({ input: '', cursor: 0, placeholder: 'Try "fix typecheck errors"', topPill: dock.topPill, bottomBar: dock.bottomBar });

    const selectPromise = session.selectOverlay({
      title: 'Connect a provider (A-Z)',
      options: buildConnectOptions(),
      searchable: true,
      pageSize: 10,
      width: 42,
      color: true,
      theme: 'sniper',
      onRender: (title, lines) => app.setOverlay(title, lines),
    });

    const plainRows = app.getLastPlainRows();
    const joined = plainRows.join('\n');
    const occurrences = joined.split('Connect a provider (A-Z)').length - 1;
    assert.equal(occurrences, 1, `expected /connect title strictly once, found ${occurrences}`);
    assert.ok(plainRows[5]?.includes('╭─ Connect a provider (A-Z)'), `expected title in row 6 hairline border, got: ${plainRows[5]}`);
    for (let r = 6; r < 15; r++) {
      assert.ok(!(plainRows[r] ?? '').includes('Connect a provider (A-Z)'), `title duplicated on row ${r + 1}`);
    }

    tty.send('\x1b');
    assert.equal(await selectPromise, null);
    app.clearOverlay();
    app.exit();
    session.dispose();
  });

  it('replaces blinding invert bar with dark-surface 48;5;236m and aligns right-side provider tags at 42 cols', () => {
    const options = buildConnectOptions();
    const requiredTags = ['anthropic', 'gemini', 'API key', 'local'] as const;

    for (const theme of ['sniper', 'oled'] as const) {
      const innerWidth = 38;
      const lines = formatMenuLines(
        'Connect a provider (A-Z)',
        options,
        { cursor: 0, query: '', pageSize: 18, scrollOffset: 0 },
        { color: true, width: innerWidth, theme, omitTitle: true },
      );

      const activeRow = lines[1] ?? '';
      assert.ok(activeRow.includes('\x1b[48;5;236m'), `${theme} active menu row must use 48;5;236m`);
      assert.ok(!activeRow.includes('\x1b[7m'), `${theme} active menu row must not use \\x1b[7m`);
      for (let i = 0; i < lines.length; i++) {
        assert.ok(!(lines[i] ?? '').includes('\x1b[7m'), `${theme} row ${i} must not use \\x1b[7m`);
        if (i !== 1) assert.ok(!(lines[i] ?? '').includes('\x1b[48;5;236m'), `${theme} inactive row ${i} must not highlight`);
      }

      const menuTagCols = new Set<number>();
      const seenTags = new Set<string>();
      for (const line of lines) {
        const plain = stripAnsi(line);
        assert.ok(visibleLen(plain) <= innerWidth, `${theme}: menu line overflowed innerWidth=${innerWidth} (got ${visibleLen(plain)})`);
        const trimmed = plain.trimEnd();
        for (const tag of requiredTags) {
          if (trimmed.endsWith(`  ${tag}`)) {
            menuTagCols.add(visibleLen(trimmed.slice(0, trimmed.length - tag.length)));
            seenTags.add(tag);
          }
        }
      }
      assert.deepEqual([...seenTags].sort(), [...requiredTags].sort(), `${theme}: expected all target provider tags`);
      assert.equal(menuTagCols.size, 1, `${theme}: misaligned tag columns inside innerWidth=${innerWidth}: ${[...menuTagCols]}`);

      const dock = formatDockHintLine({ mode: 'auto', connected: false, width: 42, color: true, theme });
      const frame = composeFrame({
        cols: 42, rows: 26, hero: makeWelcome({ theme }), transcriptLines: [], scrollOffset: 0,
        dock: { input: '', cursor: 0, overlayTitle: 'Connect a provider (A-Z)', overlayLines: lines, topPill: dock.topPill, bottomBar: dock.bottomBar },
        theme, color: true,
      });
      const panelTagCols = new Set<number>();
      for (const row of frame.plainRows) {
        assert.ok(visibleLen(row) <= 42, `${theme}: bordered frame row overflowed 42 cols`);
        for (const tag of requiredTags) {
          const m = row.match(new RegExp(`^(│ .*  )${tag.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')} +│$`));
          if (m?.[1]) panelTagCols.add(visibleLen(m[1]));
        }
      }
      assert.equal(panelTagCols.size, 1, `${theme}: misaligned tag columns inside bordered 42-col panel: ${[...panelTagCols]}`);
    }
  });

  it('keeps single focus while selection overlay is open and restores cursor on clear or prompt/secret input', () => {
    const dock = formatDockHintLine({ mode: 'auto', connected: false, width: 80, color: true, theme: 'sniper' });
    const placeholder = 'Try "fix typecheck errors"';
    const overlayLines = formatMenuLines('Connect a provider (A-Z)', buildConnectOptions(), { cursor: 0, query: '', pageSize: 6 }, { color: true, width: 76, theme: 'sniper', omitTitle: true });

    const withOverlay = composeFrame({
      cols: 80, rows: 22, hero: makeWelcome(), transcriptLines: [], scrollOffset: 0,
      dock: { input: '', cursor: 0, placeholder, overlayTitle: 'Connect a provider (A-Z)', overlayLines, topPill: dock.topPill, bottomBar: dock.bottomBar },
      theme: 'sniper', color: true,
    });
    assert.ok(!(withOverlay.plainRows[withOverlay.geometry.inputRow - 1] ?? '').includes(placeholder), 'placeholder must be suppressed during overlay');
    assert.ok(withOverlay.ansi.includes('\x1b[?25l'), 'cursor must be hidden while selection overlay is active');
    assert.ok(!withOverlay.ansi.includes('\x1b[?25h'), 'cursor-show must not be emitted while selection overlay is active');
    assert.ok((withOverlay.plainRows[21] ?? '').includes('up/down move · type filter · enter select · esc close'));

    const cleared = composeFrame({
      cols: 80, rows: 22, hero: makeWelcome(), transcriptLines: [], scrollOffset: 0,
      dock: { input: '', cursor: 0, placeholder, topPill: dock.topPill, bottomBar: dock.bottomBar },
      theme: 'sniper', color: true,
    });
    assert.ok((cleared.plainRows[cleared.geometry.inputRow - 1] ?? '').includes(placeholder));
    assert.ok(cleared.ansi.includes('\x1b[?25h'), 'cursor must be restored after overlay clears');
    assert.ok(!cleared.ansi.includes('\x1b[?25l'));
    assert.ok((cleared.plainRows[21] ?? '').includes('|| auto mode (shift+tab) · /help'));

    const withPromptPrefix = composeFrame({
      cols: 80, rows: 22, hero: makeWelcome(), transcriptLines: [], scrollOffset: 0,
      dock: { input: '', cursor: 0, placeholder, promptPrefix: '  API key: ', secretMask: true, overlayTitle: 'Connect a provider (A-Z)', overlayLines, topPill: dock.topPill, bottomBar: dock.bottomBar },
      theme: 'sniper', color: true,
    });
    assert.ok(withPromptPrefix.ansi.includes('\x1b[?25h'), 'cursor must be restored when promptPrefix/secretMask is active');
    assert.ok(!withPromptPrefix.ansi.includes('\x1b[?25l'));
  });
});

describe('v0.4.1 Stage 2 Self-Audit across all 15 src/ files', () => {
  it('passes with ok: true, filesScanned: 15, and zero findings', async () => {
    const res = await scanProjectZeroToken(getRepoRoot(), { scanDir: 'src' });
    assert.equal(res.filesScanned, 15);
    assert.deepEqual(res.findings, [], `Unexpected self-audit findings: ${JSON.stringify(res.findings)}`);
    assert.equal(res.ok, true);
  });
});
