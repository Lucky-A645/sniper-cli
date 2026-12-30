import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { after, describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';
import { scanProjectZeroToken } from '../src/bouncer.js';
import { handleSlashCommand, runCli, type CliIO, type SlashContext } from '../src/index.js';
import { getPopupState, renderPopupLines } from '../src/input.js';
import { parseActionsFromResponse, runAgentLoop, safeWebFetch } from '../src/loop.js';
import { writeNewFile } from '../src/patcher.js';
import type { ChatResponse } from '../src/shield.js';
import { ImmortalShield } from '../src/shield.js';
import {
  formatToolEvent,
  renderBox,
  renderDoneBadge,
  renderFirewallCard,
  renderFooterBar,
  renderScorecardBox,
  renderThinkingLine,
  renderWelcomeCard,
  visibleLen,
} from '../src/ui.js';
import {
  deleteSession,
  getCheckpointPath,
  getSessionsDir,
  listSessions,
  loadCheckpoint,
  loadConfig,
  loadSession,
  saveCheckpoint,
  saveConfig,
  saveSession,
  type CheckpointState,
  type SessionRecord,
  type SniperConfig,
} from '../src/vault.js';

const tempDirs: string[] = [];

async function makeTempDir(prefix = 'sniper-qa-v03-'): Promise<string> {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

function getRepoRoot(): string {
  const here = path.dirname(fileURLToPath(import.meta.url));
  const candidate = path.resolve(here, '..');
  return path.basename(candidate) === 'dist' ? path.resolve(candidate, '..') : candidate;
}

function makeIO(answers: string[], isTTY = false): { io: CliIO; out: string[]; err: string[] } {
  const q = [...answers];
  const out: string[] = [];
  const err: string[] = [];
  const io: CliIO = {
    ask: async () => q.shift() ?? '',
    print: (t) => out.push(t),
    error: (t) => err.push(t),
    isTTY,
  };
  return { io, out, err };
}

function sseResponse(events: string[]): Response {
  const encoder = new TextEncoder();
  const stream = new ReadableStream<Uint8Array>({
    start(controller) {
      for (const ev of events) controller.enqueue(encoder.encode(ev));
      controller.close();
    },
  });
  return new Response(stream, { status: 200, headers: { 'content-type': 'text/event-stream' } });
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
      apiKey: 'sk-V03MockSecret9999',
      model: 'mock-a',
      priority: 1,
      enabled: true,
    }],
    ...overrides,
  };
}

function assertFits(text: string, maxWidth: number, label: string): void {
  for (const line of text.split('\n')) {
    const len = visibleLen(line);
    assert.ok(len <= maxWidth, `${label}: line ${len} > ${maxWidth}: ${JSON.stringify(line)}`);
  }
}

after(async () => {
  await Promise.all(tempDirs.splice(0).map((d) => fs.rm(d, { recursive: true, force: true })));
});

describe('v0.3.0 Pure OLED UI, Mascot & Responsive Widths', () => {
  it('fits every UI component within 42-col (Termux) and 100-col (desktop) with open/blink/happy eyes', () => {
    const longCwd = '/home/dev/deeply/nested/workspace/super-long-repository-folder-name';
    const popup = getPopupState('/m', 2, [
      { name: '/model', description: 'Switch active model for the current provider' },
      { name: '/mode', description: 'Set execution mode (fast|loop|orchestrator|auto)' },
      { name: '/mcp', description: 'Manage local stdio and remote http MCP servers' },
    ], []);

    for (const eyes of ['open', 'blink', 'happy'] as const) {
      const card = renderWelcomeCard({
        version: '0.4.1', provider: 'gemini', model: 'gemini-2.5-flash',
        protocol: 'gemini', effort: 'high', branch: 'feat/oled-v04',
        mode: 'orchestrator', cwd: longCwd, eyes, width: 42, color: true, theme: 'oled',
      });
      const eyeGlyph = eyes === 'open' ? '█ ▄ ▄ █' : eyes === 'blink' ? '█ ─── █' : '█ ▀ ▀ █';
      assert.ok(card.includes(eyeGlyph));
      assertFits(card, 42, `welcome(${eyes},42)`);
    }

    for (const width of [42, 100]) {
      const samples: Array<[string, string]> = [
        ['welcome', renderWelcomeCard({ version: '0.4.1', provider: 'openrouter', model: 'very-long-model-name:free', protocol: 'anthropic', effort: 'max', branch: 'feature/very-long-branch-name', mode: 'orchestrator', cwd: longCwd, width, color: true, theme: 'oled' })],
        ['box', renderBox('A very long box title exceeding Termux mobile width', ['word '.repeat(25)], { width, color: true, theme: 'oled' })],
        ['footer', renderFooterBar({ mode: 'orchestrator', effort: 'high', branch: 'feature/very-long-branch', tokensUsed: 4200, tokenBudget: 16000, backupCount: 4, mcpCount: 2, width, color: true, theme: 'oled' })],
        ['thinking', renderThinkingLine('Analyzing repository layout and checking edge cases across modules', { width, color: true, theme: 'oled' })],
        ['done', renderDoneBadge({ elapsedMs: 12340, tokensUsed: 1500, ok: true, width, color: true, theme: 'oled' })],
        ['tool', formatToolEvent('patch', 'src/very/deeply/nested/auth/handler.ts', 'Replaced unsafe SQL query with parameterized call', { ok: true, width, color: true, theme: 'oled' })],
        ['firewall', renderFirewallCard({ risk: 'high', command: 'rm -rf ./dist ./coverage ./very-long-temp-directory', reasons: ['Recursive delete inside project'], width, color: true, theme: 'oled' })],
        ['scorecard', renderScorecardBox(['Requirements Verified: 5/5', 'Security Findings Patched: 3/3 (remaining: 0)'], true, { width, color: true, theme: 'oled' })],
        ['popup', renderPopupLines(popup, { width, color: true, theme: 'oled' }).join('\n')],
      ];
      for (const [label, rendered] of samples) {
        assertFits(rendered, width, `${label}(${width})`);
        assert.ok(!/\x1b\[(?:36|96)m/.test(rendered), `OLED theme must emit zero cyan in ${label}(${width})`);
      }
    }
  });

  it('supports amber & minimal themes and keeps -p/--print/--non-interactive completely plain', async () => {
    const amber = renderWelcomeCard({ version: '0.4.1', mode: 'auto', cwd: '/repo', width: 60, color: true, theme: 'amber' });
    assert.ok(amber.includes('\x1b[38;5;179m'), 'amber theme must emit muted warm gold ANSI');
    const minimal = renderWelcomeCard({ version: '0.4.1', mode: 'auto', cwd: '/repo', width: 60, color: true, theme: 'minimal' });
    assert.ok(!/[╭│╰]/.test(minimal), 'minimal theme must emit no box borders');
    assert.ok(!minimal.includes('\x1b['), 'minimal theme must emit no ANSI escapes');

    const base = await makeTempDir();
    const projectRoot = path.join(base, 'proj');
    const vaultDir = path.join(base, 'vault');
    await fs.mkdir(projectRoot, { recursive: true });
    await saveConfig(makeConfig({ mode: 'fast' }), vaultDir, projectRoot);

    for (const args of [['--non-interactive'], ['-p', 'hi'], ['--print', 'hi']]) {
      const { io, out, err } = makeIO([]);
      const code = await runCli(args, io, {
        vaultDir, projectRoot,
        runLoop: async (opts) => ({
          ok: true, summary: 'clean', steps: 1, retriesUsed: 0, filesChanged: [], testStatus: 'skipped',
          tokensUsed: { prompt: 1, completion: 1, total: 2 },
          checkpoint: { id: 'c', projectRoot, mode: opts.mode, task: opts.task, step: 1, messages: [], completedFiles: [], tokensUsed: { prompt: 1, completion: 1, total: 2 }, updatedAt: '', status: 'completed' },
        }),
      });
      assert.equal(code, 0);
      const joined = [...out, ...err].join('\n');
      assert.ok(!joined.includes('▄▀▀▀▄') && !joined.includes('▄▀▄▄▄▀▄'));
      assert.ok(!/[◐◓◑◒]/.test(joined));
      assert.ok(!joined.includes('\x1b['));
    }
  });
});

describe('Live / and @ autocomplete popup (src/input.ts)', () => {
  it('ranks slash commands (max 8), ranks @ files (max 6), returns none outside tokens, and inverts active row', () => {
    const cmds = [
      { name: '/help', description: 'Show help' },
      { name: '/model', description: 'Switch model' },
      { name: '/mode', description: 'Set mode' },
      { name: '/mcp', description: 'Manage MCP' },
      { name: '/m1', description: 'Extra' },
      { name: '/m2', description: 'Extra' },
      { name: '/m3', description: 'Extra' },
      { name: '/m4', description: 'Extra' },
      { name: '/m5', description: 'Extra' },
      { name: '/xmode', description: 'Contains mode' },
    ];
    const files = [
      'src/app.ts', 'src/api/app-handler.ts', 'docs/app.md', 'lib/my-app.ts',
      'a/app1.ts', 'b/app2.ts', 'c/app3.ts', 'd/app4.ts',
    ];

    const slash = getPopupState('/mod', 4, cmds, files);
    assert.equal(slash.kind, 'slash');
    assert.equal(slash.items[0]?.label, '/mode');
    assert.equal(slash.items[1]?.label, '/model');
    assert.equal(slash.items[2]?.label, '/xmode');

    const slashCap = getPopupState('/m', 2, cmds, files);
    assert.equal(slashCap.items.length, 8);

    const afterSpace = getPopupState('/mode fast', 10, cmds, files);
    assert.equal(afterSpace.kind, 'none');

    const at = getPopupState('check @app', 10, cmds, files);
    assert.equal(at.kind, 'at');
    assert.equal(at.items.length, 6);
    assert.equal(at.items[0]?.label, '@a/app1.ts');

    const plain = getPopupState('hello world', 5, cmds, files);
    assert.equal(plain.kind, 'none');

    const rendered = renderPopupLines(slash, { width: 50, color: true, theme: 'oled' });
    assert.ok(rendered[0]?.includes('\x1b[48;5;236m'), 'active popup row must use dark-surface highlight');
    assert.ok(!rendered[0]?.includes('\x1b[7m'), 'active popup row must not use blinding invert');
    assert.ok(!rendered[1]?.includes('\x1b[48;5;236m') && !rendered[1]?.includes('\x1b[7m'));
    assertFits(rendered.join('\n'), 50, 'popup(50)');
  });
});

describe('Real SSE streaming, thinking, effort & AbortSignal (src/shield.ts)', () => {
  it('streams OpenAI SSE (content, reasoning_content, indexed tool_calls merge, usage)', async () => {
    const tokens: string[] = [];
    const thoughts: string[] = [];
    const shield = new ImmortalShield({
      providers: [{ id: 'oai', name: 'OAI', baseUrl: 'https://oai.test/v1', protocol: 'openai', apiKey: 'sk-StreamOai1111', model: 'm', priority: 1 }],
      fetchImpl: async () => sseResponse([
        'data: {"choices":[{"delta":{"reasoning_content":"Think "}}]}\n\n',
        'data: {"choices":[{"delta":{"reasoning_content":"hard."}}]}\n\n',
        'data: {"choices":[{"delta":{"content":"Hel"}}]}\n\n',
        'data: {"choices":[{"delta":{"content":"lo"}}]}\n\n',
        'data: {"choices":[{"delta":{"tool_calls":[{"index":0,"id":"tc1","function":{"name":"read","arguments":"{\\"path\\":"}}]}}]}\n\n',
        'data: {"choices":[{"delta":{"tool_calls":[{"index":0,"function":{"arguments":"\\"a.ts\\"}"}}]}}]}\n\n',
        'data: {"choices":[],"usage":{"prompt_tokens":12,"completion_tokens":8,"total_tokens":20}}\n\n',
        'data: [DONE]\n\n',
      ]),
    });

    const res = await shield.chat({
      messages: [{ role: 'user', content: 'hi' }],
      onToken: (t) => tokens.push(t),
      onThinking: (t) => thoughts.push(t),
    });

    assert.equal(tokens.join(''), 'Hello');
    assert.equal(thoughts.join(''), 'Think hard.');
    assert.equal(res.content, 'Hello');
    assert.equal(res.thinking, 'Think hard.');
    assert.deepEqual(res.toolCalls, [{ id: 'tc1', type: 'function', function: { name: 'read', arguments: '{"path":"a.ts"}' } }]);
    assert.deepEqual(res.usage, { prompt: 12, completion: 8, total: 20 });
  });

  it('streams Anthropic SSE (content_block_start, thinking_delta, text_delta, input_json_delta, usage)', async () => {
    const tokens: string[] = [];
    const thoughts: string[] = [];
    const shield = new ImmortalShield({
      providers: [{ id: 'ant', name: 'Ant', baseUrl: 'https://ant.test', protocol: 'anthropic', apiKey: 'sk-ant-Stream2222', model: 'm', priority: 1 }],
      fetchImpl: async () => sseResponse([
        'data: {"type":"message_start","message":{"usage":{"input_tokens":30,"output_tokens":0}}}\n\n',
        'data: {"type":"content_block_start","index":0,"content_block":{"type":"thinking","thinking":""}}\n\n',
        'data: {"type":"content_block_delta","index":0,"delta":{"type":"thinking_delta","thinking":"Plan..."}}\n\n',
        'data: {"type":"content_block_start","index":1,"content_block":{"type":"text","text":""}}\n\n',
        'data: {"type":"content_block_delta","index":1,"delta":{"type":"text_delta","text":"Done!"}}\n\n',
        'data: {"type":"content_block_start","index":2,"content_block":{"type":"tool_use","id":"tu1","name":"glob","input":{}}}\n\n',
        'data: {"type":"content_block_delta","index":2,"delta":{"type":"input_json_delta","partial_json":"{\\"pattern\\":\\"*.ts\\"}"}}\n\n',
        'data: {"type":"message_delta","usage":{"output_tokens":14}}\n\n',
      ]),
    });

    const res = await shield.chat({
      messages: [{ role: 'user', content: 'go' }],
      onToken: (t) => tokens.push(t),
      onThinking: (t) => thoughts.push(t),
    });

    assert.equal(thoughts.join(''), 'Plan...');
    assert.equal(tokens.join(''), 'Done!');
    assert.equal(res.thinking, 'Plan...');
    assert.equal(res.content, 'Done!');
    assert.deepEqual(res.toolCalls, [{ id: 'tu1', type: 'function', function: { name: 'glob', arguments: '{"pattern":"*.ts"}' } }]);
    assert.deepEqual(res.usage, { prompt: 30, completion: 14, total: 44 });
  });

  it('streams Gemini SSE using x-goog-api-key header ONLY (zero ?key=), thought/text/functionCall/usageMetadata', async () => {
    const key = 'AIzaStreamGemKey3333';
    let seenUrl = '';
    let seenHdrs = new Headers();
    const tokens: string[] = [];
    const thoughts: string[] = [];
    const shield = new ImmortalShield({
      providers: [{ id: 'gem', name: 'Gem', baseUrl: 'https://gem.test/v1beta', protocol: 'gemini', apiKey: key, model: 'gemini-2.5-flash', priority: 1 }],
      fetchImpl: async (input, init) => {
        seenUrl = String(input);
        seenHdrs = new Headers(init?.headers);
        return sseResponse([
          'data: {"candidates":[{"content":{"parts":[{"thought":true,"text":"Hmm"}]}}]}\n\n',
          'data: {"candidates":[{"content":{"parts":[{"text":"OK"}]}}]}\n\n',
          'data: {"candidates":[{"content":{"parts":[{"functionCall":{"name":"read","args":{"path":"x.ts"}}}]}}],"usageMetadata":{"promptTokenCount":11,"candidatesTokenCount":7,"totalTokenCount":18}}\n\n',
        ]);
      },
    });

    const res = await shield.chat({
      messages: [{ role: 'user', content: 'check' }],
      onToken: (t) => tokens.push(t),
      onThinking: (t) => thoughts.push(t),
    });

    assert.equal(seenUrl, 'https://gem.test/v1beta/models/gemini-2.5-flash:streamGenerateContent?alt=sse');
    assert.ok(!seenUrl.includes('?key=') && !seenUrl.includes('&key=') && !seenUrl.includes(key));
    assert.equal(seenHdrs.get('x-goog-api-key'), key);
    assert.equal(thoughts.join(''), 'Hmm');
    assert.equal(tokens.join(''), 'OK');
    assert.deepEqual(res.toolCalls, [{ id: 'gem_0_read', type: 'function', function: { name: 'read', arguments: '{"path":"x.ts"}' } }]);
    assert.deepEqual(res.usage, { prompt: 11, completion: 7, total: 18 });
  });

  it('falls back cleanly to JSON when stream returns application/json, retries HTTP 400 without effort, and aborts without failover', async () => {
    const bodies: Array<Record<string, unknown>> = [];
    const tokens: string[] = [];
    const shield = new ImmortalShield({
      providers: [{ id: 'oai', name: 'OAI', baseUrl: 'https://oai.test/v1', apiKey: 'sk-EffortKey4444', model: 'm', priority: 1 }],
      fetchImpl: async (_input, init) => {
        const body = JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>;
        bodies.push(body);
        if (bodies.length === 1) {
          return new Response('Unsupported reasoning_effort parameter', { status: 400 });
        }
        return new Response(
          JSON.stringify({ choices: [{ message: { content: 'plain json fallback' } }], usage: { prompt_tokens: 3, completion_tokens: 4, total_tokens: 7 } }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        );
      },
    });

    const res = await shield.chat({
      messages: [{ role: 'user', content: 'hi' }],
      effort: 'high',
      onToken: (t) => tokens.push(t),
    });
    assert.equal(bodies.length, 2);
    assert.ok('reasoning_effort' in bodies[0]!);
    assert.equal('reasoning_effort' in bodies[1]!, false);
    assert.equal(res.content, 'plain json fallback');
    assert.equal(tokens.join(''), 'plain json fallback');

    // AbortSignal must throw AbortError immediately without calling backup provider or cooling down p1.
    let backupCalled = false;
    const ctrl = new AbortController();
    const abortShield = new ImmortalShield({
      providers: [
        { id: 'p1', name: 'P1', baseUrl: 'https://p1.test/v1', apiKey: 'sk-AbortKey1', model: 'm', priority: 1 },
        { id: 'p2', name: 'P2', baseUrl: 'https://p2.test/v1', apiKey: 'sk-AbortKey2', model: 'm', priority: 2 },
      ],
      fetchImpl: async (input) => {
        if (String(input).includes('p2.test')) backupCalled = true;
        ctrl.abort();
        const err = new Error('aborted');
        err.name = 'AbortError';
        throw err;
      },
    });

    await assert.rejects(
      () => abortShield.chat({ messages: [{ role: 'user', content: 'stop' }], signal: ctrl.signal }),
      (err: Error) => err.name === 'AbortError',
    );
    assert.equal(backupCalled, false);
    assert.equal(abortShield.getProviderStatuses()[0]?.coolingDown, false);
  });
});

describe('Parallel read-only tools, SSRF-safe web_fetch, and scoped subagent (src/loop.ts)', () => {
  it('runs parallel read-only tools concurrently via Promise.all and keeps mutating calls sequential', async () => {
    const base = await makeTempDir();
    const projectRoot = path.join(base, 'proj');
    const vaultDir = path.join(base, 'vault');
    await fs.mkdir(projectRoot, { recursive: true });
    await fs.writeFile(path.join(projectRoot, 'a.ts'), 'export const a = 1;\n', 'utf8');
    await fs.writeFile(path.join(projectRoot, 'b.ts'), 'export const b = 2;\n', 'utf8');

    const parsed = parseActionsFromResponse({
      content: '',
      toolCalls: [
        { id: 'r1', function: { name: 'read', arguments: '{"path":"a.ts"}' } },
        { id: 'r2', function: { name: 'read', arguments: '{"path":"b.ts"}' } },
      ],
    });
    assert.equal(parsed.length, 2);

    const toolEvents: string[] = [];
    let step = 0;
    const res = await runAgentLoop({
      projectRoot, vaultDir, task: 'Read two files', mode: 'fast',
      onToolEvent: (_kind, title) => toolEvents.push(title),
      shield: {
        getActiveProviderId: () => 'mock',
        chat: async () => {
          step += 1;
          if (step === 1) {
            return {
              providerId: 'mock', model: 'm', fallbackCount: 0, usage: { prompt: 5, completion: 5, total: 10 }, content: '',
              toolCalls: [
                { id: 'r1', function: { name: 'read', arguments: '{"path":"a.ts"}' } },
                { id: 'r2', function: { name: 'read', arguments: '{"path":"b.ts"}' } },
              ],
            };
          }
          if (step === 2) {
            return {
              providerId: 'mock', model: 'm', fallbackCount: 0, usage: { prompt: 5, completion: 5, total: 10 }, content: '',
              toolCalls: [
                { id: 'w1', function: { name: 'write_new', arguments: '{"path":"c.ts","content":"export const c = 3;\\n"}' } },
                { id: 'p1', function: { name: 'patch', arguments: '{"path":"c.ts","target":"c = 3","replacement":"c = 4"}' } },
              ],
            };
          }
          return { providerId: 'mock', model: 'm', fallbackCount: 0, usage: { prompt: 2, completion: 2, total: 4 }, content: '{"tool":"done","summary":"done"}' };
        },
      },
    });
    assert.equal(res.ok, true);
    assert.ok(toolEvents.includes('Parallel (2 reads)'));
    assert.equal(toolEvents.filter((t) => t.startsWith('Parallel')).length, 1, 'mutating calls must run sequentially');
    assert.equal(await fs.readFile(path.join(projectRoot, 'c.ts'), 'utf8'), 'export const c = 4;\n');

    // Deterministic barrier proof that parallel web_fetch calls truly overlap in Promise.all.
    let started = 0;
    let release!: () => void;
    const gate = new Promise<void>((resolve) => { release = resolve; });
    const parEvents: string[] = [];
    let wStep = 0;
    const wRes = await runAgentLoop({
      projectRoot, vaultDir, task: 'Fetch two docs', mode: 'fast',
      confirm: async () => true,
      lookupImpl: async () => [{ address: '93.184.216.34' }],
      fetchImpl: async (url) => {
        started += 1;
        if (started === 2) release();
        await Promise.race([gate, new Promise<void>((_, rej) => setTimeout(() => rej(new Error('not parallel')), 500))]);
        return new Response(`<html><body>${String(url)}</body></html>`, { status: 200, headers: { 'content-type': 'text/html' } });
      },
      onToolEvent: (_k, title) => parEvents.push(title),
      shield: {
        getActiveProviderId: () => 'mock',
        chat: async () => {
          wStep += 1;
          if (wStep === 1) {
            return {
              providerId: 'mock', model: 'm', fallbackCount: 0, usage: { prompt: 1, completion: 1, total: 2 }, content: '',
              toolCalls: [
                { id: 'f1', function: { name: 'web_fetch', arguments: '{"url":"https://one.example.test"}' } },
                { id: 'f2', function: { name: 'web_fetch', arguments: '{"url":"https://two.example.test"}' } },
              ],
            };
          }
          return { providerId: 'mock', model: 'm', fallbackCount: 0, usage: { prompt: 1, completion: 1, total: 2 }, content: '{"tool":"done","summary":"fetched"}' };
        },
      },
    });
    assert.equal(wRes.ok, true);
    assert.equal(started, 2);
    assert.ok(parEvents.includes('Parallel (2 reads)'));
  });

  it('safeWebFetch blocks all SSRF targets (private/loopback/metadata/file/DNS/redirect) and strips/scrubs valid HTML', async () => {
    const blockedUrls = [
      'http://127.0.0.1/admin',
      'http://169.254.169.254/latest/meta-data',
      'http://10.0.0.1/',
      'http://172.16.0.1/',
      'http://192.168.1.1/',
      'http://[::1]/',
      'http://[::ffff:127.0.0.1]/',
      'http://localhost:3000/',
      'file:///etc/passwd',
    ];
    for (const url of blockedUrls) {
      await assert.rejects(() => safeWebFetch(url, { fetchImpl: async () => { throw new Error('must not fetch'); } }), `${url} must be blocked`);
    }

    await assert.rejects(
      () => safeWebFetch('https://sneaky.example.test', {
        lookupImpl: async () => [{ address: '10.1.2.3' }],
        fetchImpl: async () => { throw new Error('must not fetch'); },
      }),
      /private or loopback/i,
    );

    await assert.rejects(
      () => safeWebFetch('https://redir.example.test', {
        lookupImpl: async () => [{ address: '93.184.216.34' }],
        fetchImpl: async () => new Response('', { status: 302, headers: { location: 'http://127.0.0.1/secret' } }),
      }),
    );

    const secret = 'nvapi-WebFetchSecret8888';
    const fetched = await safeWebFetch('https://docs.example.test/page', {
      lookupImpl: async () => [{ address: '93.184.216.34' }],
      maxChars: 80,
      extraSecrets: [secret],
      fetchImpl: async () => new Response(
        `<html><head><style>body{color:red}</style><script>alert(1)</script></head><body><h1>Docs &amp; Guide</h1><p>Key ${secret} &lt;ok&gt; &quot;hi&quot; ${'x'.repeat(120)}</p></body></html>`,
        { status: 200, headers: { 'content-type': 'text/html' } },
      ),
    });
    assert.equal(fetched.truncated, true);
    assert.ok(!fetched.text.includes('alert(1)'));
    assert.ok(!fetched.text.includes('color:red'));
    assert.ok(!fetched.text.includes(secret));
    assert.ok(fetched.text.includes('Docs & Guide'));
    assert.ok(fetched.text.includes('[REDACTED]'));
    assert.ok(fetched.text.includes('<ok>'));
    assert.ok(fetched.text.includes('"hi"'));
  });

  it('scopes subagent to read-only planOnly (max 5 steps, no recursion), merges tokens, and leaves parent checkpoint untouched', async () => {
    const base = await makeTempDir();
    const projectRoot = path.join(base, 'proj');
    const vaultDir = path.join(base, 'vault');
    await fs.mkdir(projectRoot, { recursive: true });
    await fs.writeFile(path.join(projectRoot, 'note.txt'), 'hello\n', 'utf8');

    const parentCp: CheckpointState = {
      id: 'parent-cp', projectRoot, mode: 'loop', task: 'Investigate', step: 0,
      messages: [{ role: 'user', content: 'Investigate' }], completedFiles: [],
      tokensUsed: { prompt: 0, completion: 0, total: 0 }, updatedAt: '2026-01-01T00:00:00.000Z', status: 'running',
    };
    await saveCheckpoint(parentCp, vaultDir);

    let childSteps = 0;
    let sawSubagentBlocked = false;
    let parentStep = 0;
    const res = await runAgentLoop({
      projectRoot, vaultDir, task: 'Investigate', mode: 'fast', checkpoint: parentCp,
      shield: {
        getActiveProviderId: () => 'mock',
        chat: async (req): Promise<ChatResponse> => {
          const isChild = (req.messages[0]?.content ?? '').includes('read-only');
          if (isChild) {
            assert.equal((req.tools as Array<{ function: { name: string } }> | undefined)?.some((t) => t.function.name === 'subagent') ?? false, false);
            childSteps += 1;
            if (childSteps === 1) {
              return { providerId: 'mock', model: 'm', fallbackCount: 0, usage: { prompt: 10, completion: 5, total: 15 }, content: '{"tool":"write_new","path":"bad.ts","content":"x"}' };
            }
            if (childSteps === 2) {
              return { providerId: 'mock', model: 'm', fallbackCount: 0, usage: { prompt: 10, completion: 5, total: 15 }, content: '{"tool":"subagent","task":"recurse"}' };
            }
            const last = req.messages[req.messages.length - 1]?.content ?? '';
            if (last.toLowerCase().includes('subagent')) sawSubagentBlocked = true;
            return { providerId: 'mock', model: 'm', fallbackCount: 0, usage: { prompt: 5, completion: 5, total: 10 }, content: '{"tool":"done","summary":"Child read-only summary"}' };
          }
          parentStep += 1;
          if (parentStep === 1) {
            return { providerId: 'mock', model: 'm', fallbackCount: 0, usage: { prompt: 10, completion: 10, total: 20 }, content: '{"tool":"subagent","task":"Inspect note.txt"}' };
          }
          const last = req.messages[req.messages.length - 1]?.content ?? '';
          assert.match(last, /Child read-only summary/);
          return { providerId: 'mock', model: 'm', fallbackCount: 0, usage: { prompt: 5, completion: 5, total: 10 }, content: '{"tool":"done","summary":"Parent done"}' };
        },
      },
    });

    assert.equal(res.ok, true);
    assert.equal(sawSubagentBlocked, true);
    assert.equal(res.tokensUsed.total, 20 + 40 + 10);
    await assert.rejects(() => fs.access(path.join(projectRoot, 'bad.ts')));

    const saved = await loadCheckpoint(projectRoot, vaultDir);
    assert.ok(saved);
    assert.equal(saved.id, 'parent-cp');
    assert.equal(saved.status, 'completed');
    assert.ok(await fs.stat(getCheckpointPath(projectRoot, vaultDir)));
  });
});

describe('Persistent multi-sessions (src/vault.ts)', () => {
  it('saves/loads/lists/deletes sessions (0o700/0o600), sorts newest-first, filters by project, and blocks traversal IDs', async () => {
    const base = await makeTempDir();
    const vaultDir = path.join(base, 'vault');
    const projA = path.join(base, 'proj-a');
    const projB = path.join(base, 'proj-b');
    await fs.mkdir(projA, { recursive: true });
    await fs.mkdir(projB, { recursive: true });

    const mk = (id: string, projectRoot: string, updatedAt: string): SessionRecord => ({
      id, projectRoot, title: id, mode: 'auto', messages: [{ role: 'user', content: id }],
      tokensUsed: { prompt: 1, completion: 2, total: 3 }, createdAt: updatedAt, updatedAt, status: 'completed',
    });

    const p1 = await saveSession(mk('sess-old', projA, '2026-01-01T00:00:00.000Z'), vaultDir);
    await saveSession(mk('sess-new', projA, '2026-02-01T00:00:00.000Z'), vaultDir);
    await saveSession(mk('sess-other', projB, '2026-03-01T00:00:00.000Z'), vaultDir);

    if (process.platform !== 'win32') {
      assert.equal((await fs.stat(getSessionsDir(vaultDir))).mode & 0o777, 0o700);
      assert.equal((await fs.stat(p1)).mode & 0o777, 0o600);
    }

    assert.equal((await loadSession('sess-new', vaultDir))?.title, 'sess-new');
    assert.deepEqual((await listSessions(projA, vaultDir)).map((s) => s.id), ['sess-new', 'sess-old']);
    assert.equal((await listSessions(undefined, vaultDir)).length, 3);

    await deleteSession('sess-old', vaultDir);
    assert.equal(await loadSession('sess-old', vaultDir), null);

    await assert.rejects(() => saveSession(mk('../escape', projA, '2026-01-01T00:00:00.000Z'), vaultDir), /Invalid session id/);
    await assert.rejects(() => loadSession('../escape', vaultDir), /Invalid session id/);
    await assert.rejects(() => deleteSession('../escape', vaultDir), /Invalid session id/);
  });
});

describe('v0.3.0 Pro slash commands (src/index.ts)', () => {
  it('handles /model, /effort, /theme, /diff, /init, /doctor, and /resume multi-session', async () => {
    const base = await makeTempDir();
    const projectRoot = path.join(base, 'proj');
    const vaultDir = path.join(base, 'vault');
    await fs.mkdir(projectRoot, { recursive: true });
    await fs.writeFile(path.join(projectRoot, 'index.js'), 'export const x = 1;\n', 'utf8');
    await writeNewFile(projectRoot, 'added.txt', 'hello\n');

    const config = makeConfig();
    await saveConfig(config, vaultDir, projectRoot);

    // /model switches model without re-entering API key
    const modelIo = makeIO(['2']);
    const modelCtx: SlashContext = {
      config, projectRoot, vaultDir, io: modelIo.io,
      fetchImpl: async () => new Response(JSON.stringify({ data: [{ id: 'model-one' }, { id: 'model-two' }] }), { status: 200 }),
    };
    await handleSlashCommand('/model', modelCtx);
    assert.equal(config.providers[0]?.model, 'model-two');
    assert.equal(config.providers[0]?.apiKey, 'sk-V03MockSecret9999');
    assert.equal((await loadConfig(vaultDir)).providers[0]?.model, 'model-two');

    // /effort & /theme direct + persisted + invalid rejected
    const effIo = makeIO([]);
    await handleSlashCommand('/effort high', { config, projectRoot, vaultDir, io: effIo.io });
    assert.equal((await loadConfig(vaultDir)).effort, 'high');
    const badEff = makeIO([]);
    await handleSlashCommand('/effort ultra', { config, projectRoot, vaultDir, io: badEff.io });
    assert.match(badEff.err.join('\n'), /Invalid effort/);

    const themeIo = makeIO([]);
    await handleSlashCommand('/theme amber', { config, projectRoot, vaultDir, io: themeIo.io });
    assert.equal((await loadConfig(vaultDir)).theme, 'amber');
    const badTheme = makeIO([]);
    await handleSlashCommand('/theme neon', { config, projectRoot, vaultDir, io: badTheme.io });
    assert.match(badTheme.err.join('\n'), /Invalid theme/);

    // /diff falls back to .sniper-undo/ in non-git dir
    const diffIo = makeIO([]);
    await handleSlashCommand('/diff', { config, projectRoot, vaultDir, io: diffIo.io });
    assert.match(diffIo.out.join('\n'), /added\.txt/);

    // /init respects decline then creates SNIPER.md on confirm
    const initNo = makeIO(['n']);
    await handleSlashCommand('/init', { config, projectRoot, vaultDir, io: initNo.io });
    await assert.rejects(() => fs.access(path.join(projectRoot, 'SNIPER.md')));
    const initYes = makeIO(['y']);
    await handleSlashCommand('/init', { config, projectRoot, vaultDir, io: initYes.io });
    assert.match(await fs.readFile(path.join(projectRoot, 'SNIPER.md'), 'utf8'), /## Stack/);

    // /doctor uses injected probe & fetchImpl cleanly
    const docIo = makeIO([]);
    await handleSlashCommand('/doctor', {
      config, projectRoot, vaultDir, io: docIo.io,
      fetchImpl: async () => new Response(JSON.stringify({ choices: [{ message: { content: 'ok' } }] }), { status: 200 }),
      probe: async () => ({ exitCode: 1, stdout: '', stderr: '' }),
    });
    const docOut = docIo.out.join('\n');
    assert.match(docOut, /Node:/);
    assert.match(docOut, /config\.json:/);
    assert.match(docOut, /mock\/model-two/);
    assert.match(docOut, /Media:/);

    // /resume loads saved session checkpoint in non-TTY fallback (or session in TTY)
    const session: SessionRecord = {
      id: 'saved-s1', projectRoot, title: 'Auth refactor', mode: 'loop',
      messages: [{ role: 'user', content: 'Refactor auth' }], tokensUsed: { prompt: 4, completion: 4, total: 8 },
      createdAt: '2026-02-01T00:00:00.000Z', updatedAt: '2026-02-01T00:00:00.000Z', status: 'paused',
    };
    await saveSession(session, vaultDir);
    const cp: CheckpointState = {
      id: 'cp-fallback', projectRoot, mode: 'loop', task: 'Resume me', step: 2,
      messages: [], completedFiles: [], tokensUsed: { prompt: 2, completion: 2, total: 4 },
      updatedAt: '2026-02-01T00:00:00.000Z', status: 'paused',
    };
    await saveCheckpoint(cp, vaultDir);
    const resNonTty = await handleSlashCommand('/resume', { config, projectRoot, vaultDir, io: makeIO([]).io });
    assert.equal(resNonTty.resumeCheckpoint?.id, 'cp-fallback');
    assert.ok((await listSessions(projectRoot, vaultDir)).some((s) => s.id === 'saved-s1'));
  });
});

describe('v0.4.0 Stage 2 Self-Audit across all 15 src/ files', () => {
  it('passes with ok: true, filesScanned: 15, and zero findings', async () => {
    const res = await scanProjectZeroToken(getRepoRoot(), { scanDir: 'src' });
    assert.equal(res.filesScanned, 15);
    assert.deepEqual(res.findings, [], `Unexpected self-audit findings: ${JSON.stringify(res.findings)}`);
    assert.equal(res.ok, true);
  });
});
