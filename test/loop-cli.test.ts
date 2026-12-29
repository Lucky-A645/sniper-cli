import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { after, describe, it } from 'node:test';
import {
  createFirewallConfirmer,
  formatStatusBar,
  handleSlashCommand,
  maskKey,
  runCli,
  runOnboarding,
  type CliIO,
} from '../src/index.js';
import {
  detectStack,
  parseActionFromResponse,
  routeMode,
  runAgentLoop,
  type LoopOptions,
} from '../src/loop.js';
import { formatScorecard, type OrchestratorScorecard } from '../src/orchestrator.js';
import { applyPatch, writeNewFile } from '../src/patcher.js';
import type { ChatRequest, ChatResponse } from '../src/shield.js';
import {
  assertNotInsideProject,
  loadCheckpoint,
  loadConfig,
  saveCheckpoint,
  saveConfig,
  type CheckpointState,
  type ProviderConfig,
  type SniperConfig,
} from '../src/vault.js';

const tempDirs: string[] = [];

async function makeTempDir(prefix = 'sniper-qa-p2-'): Promise<string> {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

function makeIO(answers: string[]): { io: CliIO; out: string[]; err: string[] } {
  const queue = [...answers];
  const out: string[] = [];
  const err: string[] = [];
  const io: CliIO = {
    ask: async () => queue.shift() ?? '',
    print: (text) => out.push(text),
    error: (text) => err.push(text),
  };
  return { io, out, err };
}

function makeProvider(overrides: Partial<ProviderConfig> = {}): ProviderConfig {
  return {
    id: 'nvidia',
    name: 'NVIDIA NIM',
    baseUrl: 'https://integrate.api.nvidia.com/v1',
    apiKey: 'nvapi-SecretKeyTest9876',
    model: 'llama-3.1-70b',
    priority: 1,
    enabled: true,
    ...overrides,
  };
}

function makeConfig(overrides: Partial<SniperConfig> = {}): SniperConfig {
  return {
    version: 1,
    mode: 'auto',
    maxRetries: 3,
    maxTokensBudget: 6000,
    providers: [makeProvider()],
    ...overrides,
  };
}

function makeResp(
  partial: Partial<ChatResponse> & Pick<ChatResponse, 'content'>,
): ChatResponse {
  return {
    providerId: 'mock',
    model: 'mock-model',
    usage: { prompt: 10, completion: 5, total: 15 },
    fallbackCount: 0,
    ...partial,
  };
}

after(async () => {
  await Promise.all(
    tempDirs.splice(0).map((dir) => fs.rm(dir, { recursive: true, force: true })),
  );
});

describe('vault symlink hardening', () => {
  it('blocks symlinked vault dir and non-existent leaf beneath symlinked parent pointing inside projectRoot', async () => {
    const base = await makeTempDir();
    const projectRoot = path.join(base, 'repo');
    const internalSub = path.join(projectRoot, 'internal');
    const siblingDir = path.join(base, 'repo-vault');
    await fs.mkdir(internalSub, { recursive: true });
    await fs.mkdir(siblingDir, { recursive: true });

    assert.doesNotThrow(() => assertNotInsideProject(siblingDir, projectRoot));

    if (process.platform !== 'win32') {
      const symlinkVault = path.join(base, 'link-to-repo-internal');
      await fs.symlink(internalSub, symlinkVault, 'dir');

      assert.throws(() => assertNotInsideProject(symlinkVault, projectRoot), /inside project directory/i);
      assert.throws(
        () => assertNotInsideProject(path.join(symlinkVault, 'future-leaf', 'config.json'), projectRoot),
        /inside project directory/i,
      );
    }
  });
});

describe('detectStack', () => {
  it('detects web, node, python, android (gradlew vs gradle), and unknown stacks', async () => {
    const webDir = await makeTempDir();
    await fs.writeFile(
      path.join(webDir, 'package.json'),
      JSON.stringify({
        dependencies: { react: '^19.0.0' },
        devDependencies: { vite: '^6.0.0' },
        scripts: { build: 'vite build', test: 'echo "Error: no test specified" && exit 1' },
      }),
      'utf8',
    );
    const web = await detectStack(webDir);
    assert.equal(web.kind, 'web');
    assert.equal(web.framework, 'vite');
    assert.equal(web.buildCmd, 'npm run build');
    assert.equal(web.testCmd, undefined);

    const nodeDir = await makeTempDir();
    await fs.writeFile(
      path.join(nodeDir, 'package.json'),
      JSON.stringify({ scripts: { build: 'tsc', test: 'node --test' } }),
      'utf8',
    );
    const node = await detectStack(nodeDir);
    assert.deepEqual(node, { kind: 'node', buildCmd: 'npm run build', testCmd: 'npm test' });

    const pyDir = await makeTempDir();
    await fs.writeFile(path.join(pyDir, 'pyproject.toml'), '[project]\nname = "demo"\n', 'utf8');
    assert.deepEqual(await detectStack(pyDir), { kind: 'python', testCmd: 'pytest' });

    const pyReqDir = await makeTempDir();
    await fs.writeFile(path.join(pyReqDir, 'requirements.txt'), 'pytest\n', 'utf8');
    assert.deepEqual(await detectStack(pyReqDir), { kind: 'python', testCmd: 'pytest' });

    const androidGradler = await makeTempDir();
    await fs.writeFile(path.join(androidGradler, 'build.gradle'), '', 'utf8');
    assert.deepEqual(await detectStack(androidGradler), { kind: 'android', testCmd: 'gradle test' });

    const androidWrapper = await makeTempDir();
    await fs.writeFile(path.join(androidWrapper, 'gradlew'), '#!/bin/sh\n', 'utf8');
    assert.deepEqual(await detectStack(androidWrapper), { kind: 'android', testCmd: './gradlew test' });

    const emptyDir = await makeTempDir();
    assert.deepEqual(await detectStack(emptyDir), { kind: 'unknown' });
  });
});

describe('routeMode', () => {
  it('routes trivial tasks to fast, iterative bugs/features to loop, and app/security specs to orchestrator', () => {
    assert.equal(routeMode('Fix typo in README header').mode, 'fast');
    assert.equal(routeMode('Explain how src/vault.ts works').mode, 'fast');
    assert.equal(routeMode('Fix failing unit test in math.ts').mode, 'loop');
    assert.equal(routeMode('Implement caching helper and run tests').mode, 'loop');
    assert.equal(routeMode('Build a full-stack app with JWT auth and security audit').mode, 'orchestrator');
    assert.equal(routeMode('Run a security audit on our checkout flow').mode, 'orchestrator');
  });
});

describe('parseActionFromResponse', () => {
  it('parses native tool calls and aliases, fenced json, and bare balanced JSON with escaped braces', () => {
    assert.deepEqual(
      parseActionFromResponse({
        content: '',
        toolCalls: [{ id: '1', function: { name: 'read_file', arguments: '{"path":"a.ts","startLine":2,"endLine":8}' } }],
      }),
      { tool: 'read', path: 'a.ts', startLine: 2, endLine: 8 },
    );
    assert.deepEqual(
      parseActionFromResponse({
        content: '',
        toolCalls: [{ function: { name: 'apply_patch', arguments: { path: 'a.ts', target: 'x', replacement: 'y' } } }],
      }),
      { tool: 'patch', path: 'a.ts', target: 'x', replacement: 'y' },
    );
    assert.deepEqual(
      parseActionFromResponse({
        content: '',
        toolCalls: [{ function: { name: 'write_new_file', arguments: '{"path":"n.ts","content":"hi"}' } }],
      }),
      { tool: 'write_new', path: 'n.ts', content: 'hi' },
    );
    assert.deepEqual(
      parseActionFromResponse({
        content: '',
        toolCalls: [{ function: { name: 'run_command', arguments: '{"command":"npm test"}' } }],
      }),
      { tool: 'run', command: 'npm test' },
    );
    assert.deepEqual(
      parseActionFromResponse({
        content: '',
        toolCalls: [{ function: { name: 'finish', arguments: '{"summary":"all set"}' } }],
      }),
      { tool: 'done', summary: 'all set' },
    );

    assert.deepEqual(
      parseActionFromResponse({
        content: 'Here you go:\n```json\n{"tool":"read","path":"src/index.ts"}\n```',
      }),
      { tool: 'read', path: 'src/index.ts' },
    );

    assert.deepEqual(
      parseActionFromResponse({
        content:
          'Sure! Applying {"tool":"patch","path":"a.ts","target":"const s = \\"}\\";","replacement":"const s = \\"{ok}\\";"} now.',
      }),
      { tool: 'patch', path: 'a.ts', target: 'const s = "}";', replacement: 'const s = "{ok}";' },
    );
  });

  it('returns null without throwing on malformed, incomplete, or unknown actions', () => {
    assert.equal(parseActionFromResponse({ content: '' }), null);
    assert.equal(parseActionFromResponse({ content: 'no json here' }), null);
    assert.equal(parseActionFromResponse({ content: '{"tool":"patch","path":"a.ts"}' }), null);
    assert.equal(parseActionFromResponse({ content: '{"tool":"unknown_tool","path":"a.ts"}' }), null);
    assert.equal(parseActionFromResponse({ content: '{"tool":"read","path":' }), null);
    assert.equal(
      parseActionFromResponse({
        content: '',
        toolCalls: [{ function: { name: 'read_file', arguments: '{bad json' } }],
      }),
      null,
    );
  });
});

describe('runAgentLoop', () => {
  it('falls back immediately without tools when provider returns HTTP 400 rejecting tools', async () => {
    const base = await makeTempDir();
    const projectRoot = path.join(base, 'proj');
    const vaultDir = path.join(base, 'vault');
    await fs.mkdir(projectRoot, { recursive: true });

    const seenHasTools: boolean[] = [];
    const shield: LoopOptions['shield'] = {
      getActiveProviderId: () => 'fallback-test',
      chat: async (req: ChatRequest) => {
        const hasTools = req.tools !== undefined;
        seenHasTools.push(hasTools);
        if (hasTools) {
          throw new Error('Request rejected (HTTP 400): tools parameter unsupported');
        }
        return makeResp({
          content: '```json\n{"tool":"done","summary":"completed via json fallback"}\n```',
        });
      },
    };

    const res = await runAgentLoop({
      projectRoot,
      vaultDir,
      task: 'Explain greeting',
      mode: 'fast',
      shield,
    });

    assert.equal(res.ok, true);
    assert.equal(res.testStatus, 'skipped');
    assert.equal(res.summary, 'completed via json fallback');
    assert.deepEqual(seenHasTools, [true, false]);
  });

  it('runs read -> write_new -> patch -> failing test -> patch -> passing test and emits diffs', async () => {
    const base = await makeTempDir();
    const projectRoot = path.join(base, 'proj');
    const vaultDir = path.join(base, 'vault');
    await fs.mkdir(projectRoot, { recursive: true });

    await fs.writeFile(
      path.join(projectRoot, 'package.json'),
      JSON.stringify({ name: 'demo', type: 'module', scripts: { test: 'node test.mjs' } }),
      'utf8',
    );
    await fs.writeFile(path.join(projectRoot, 'math.mjs'), 'export function add(a, b) { return a - b; }\n', 'utf8');
    await fs.writeFile(
      path.join(projectRoot, 'test.mjs'),
      "import assert from 'node:assert/strict';\nimport { add } from './math.mjs';\nassert.equal(add(2, 3), 5);\n",
      'utf8',
    );

    const script: ChatResponse[] = [
      makeResp({ content: '{"tool":"read","path":"math.mjs"}' }),
      makeResp({ content: '{"tool":"write_new","path":"note.txt","content":"fixing add\\n"}' }),
      makeResp({ content: '{"tool":"patch","path":"math.mjs","target":"return a - b;","replacement":"return a * b;"}' }),
      makeResp({ content: '{"tool":"done","summary":"first attempt"}' }),
      makeResp({ content: '{"tool":"patch","path":"math.mjs","target":"return a * b;","replacement":"return a + b;"}' }),
      makeResp({ content: '{"tool":"done","summary":"fixed add properly"}' }),
    ];
    let idx = 0;
    const seenFeedback: string[] = [];
    const diffs: string[] = [];

    const res = await runAgentLoop({
      projectRoot,
      vaultDir,
      task: 'Fix failing add test',
      mode: 'loop',
      maxRetries: 3,
      color: false,
      onDiff: (d) => diffs.push(d),
      shield: {
        getActiveProviderId: () => 'mock',
        chat: async (req) => {
          const lastMsg = req.messages[req.messages.length - 1];
          if (lastMsg?.role === 'user') seenFeedback.push(lastMsg.content);
          return script[idx++] ?? makeResp({ content: '{"tool":"done","summary":"extra"}' });
        },
      },
    });

    assert.equal(res.ok, true);
    assert.equal(res.testStatus, 'passed');
    assert.equal(res.retriesUsed, 1);
    assert.equal(res.lastError, undefined);
    assert.deepEqual(res.filesChanged.sort(), ['math.mjs', 'note.txt']);
    assert.equal(diffs.length, 3);
    assert.ok(seenFeedback.some((f) => f.includes('Self-test "npm test" failed')));

    const savedCp = await loadCheckpoint(projectRoot, vaultDir);
    assert.ok(savedCp);
    assert.equal(savedCp.status, 'completed');
  });

  it('stops cleanly at maxRetries when tests keep failing, and feeds firewall denials back cleanly', async () => {
    const base = await makeTempDir();
    const projectRoot = path.join(base, 'proj');
    const vaultDir = path.join(base, 'vault');
    await fs.mkdir(projectRoot, { recursive: true });
    await fs.writeFile(
      path.join(projectRoot, 'package.json'),
      JSON.stringify({ name: 'fail-demo', scripts: { test: 'node -e "process.exit(1)"' } }),
      'utf8',
    );
    // Use script without node -e so Firewall allows npm test automatically:
    await fs.writeFile(path.join(projectRoot, 'fail.mjs'), 'console.error("BOOM"); process.exit(1);\n', 'utf8');
    await fs.writeFile(
      path.join(projectRoot, 'package.json'),
      JSON.stringify({ name: 'fail-demo', scripts: { test: 'node fail.mjs' } }),
      'utf8',
    );

    const feedback: string[] = [];
    let call = 0;
    const res = await runAgentLoop({
      projectRoot,
      vaultDir,
      task: 'Fix broken build',
      mode: 'loop',
      maxRetries: 2,
      maxSteps: 10,
      confirm: async () => false,
      shield: {
        getActiveProviderId: () => 'mock',
        chat: async (req) => {
          const last = req.messages[req.messages.length - 1];
          if (last) feedback.push(last.content);
          call += 1;
          if (call === 1) return makeResp({ content: '{"tool":"run","command":"rm -rf /"}' });
          if (call === 2) return makeResp({ content: '{"tool":"run","command":"sudo ls"}' });
          return makeResp({ content: '{"tool":"done","summary":"attempt"}' });
        },
      },
    });

    assert.equal(res.ok, false);
    assert.equal(res.testStatus, 'failed');
    assert.equal(res.retriesUsed, 2);
    assert.ok(res.lastError);
    assert.ok(feedback.some((f) => /Firewall blocked/i.test(f)));
    assert.ok(feedback.some((f) => /Firewall denied/i.test(f)));

    const savedCp = await loadCheckpoint(projectRoot, vaultDir);
    assert.ok(savedCp);
    assert.equal(savedCp.status, 'failed');
  });
});

describe('CLI UX, onboarding, slash commands, and flags', () => {
  it('maskKey, formatStatusBar, and createFirewallConfirmer behave securely and compactly', async () => {
    assert.equal(maskKey(''), '(none)');
    assert.equal(maskKey('   '), '(none)');
    assert.equal(maskKey('nvapi-SuperSecret1234'), '****1234');
    assert.ok(!maskKey('nvapi-SuperSecret1234').includes('SuperSecret'));

    assert.equal(
      formatStatusBar({
        provider: 'nvidia',
        model: 'llama-3.1',
        mode: 'auto',
        tokensUsed: 1200,
        tokenBudget: 6000,
        backupCount: 2,
      }),
      '[nvidia/llama-3.1 | auto | 1.2k/6k tok | undo:2]',
    );
    assert.equal(
      formatStatusBar({ mode: 'fast', tokensUsed: 0, tokenBudget: 500, backupCount: 0 }),
      '[none | fast | 0/500 tok | undo:0]',
    );

    const assessment = { command: 'rm -rf dist', verdict: 'confirm' as const, risk: 'high' as const, reasons: ['recursive delete'] };
    for (const yes of ['y', 'YES', 'Allow']) {
      const { io } = makeIO([yes]);
      assert.equal(await createFirewallConfirmer(io)(assessment), true);
    }
    for (const no of ['n', '', 'maybe', 'deny']) {
      const { io } = makeIO([no]);
      assert.equal(await createFirewallConfirmer(io)(assessment), false);
    }
  });

  it('runOnboarding supports preset + backup provider saved 0o600 outside project and manual fallback with scrubbed key', async () => {
    const base = await makeTempDir();
    const projectRoot = path.join(base, 'app');
    const vaultDir = path.join(base, 'vault');
    await fs.mkdir(projectRoot, { recursive: true });

    const { io, out } = makeIO([
      '11', // NVIDIA NIM (A-Z)
      '', // default URL
      'nvapi-OnboardKey1111',
      '2', // pick second model (sorted: alpha, beta)
      'y', // add backup
      '12', // Ollama (A-Z)
      '', // default URL
      '', // optional key
      '1', // pick model
      'n', // done
    ]);

    const mockFetch: typeof fetch = async (input) => {
      const url = String(input);
      if (url.endsWith('/models')) {
        return new Response(JSON.stringify({ data: [{ id: 'beta-model' }, { id: 'alpha-model' }] }), { status: 200 });
      }
      return new Response(JSON.stringify({ choices: [{ message: { content: 'ok' } }] }), { status: 200 });
    };

    const cfg = await runOnboarding(io, { vaultDir, projectRoot, fetchImpl: mockFetch });
    assert.equal(cfg.providers.length, 2);
    assert.equal(cfg.providers[0]?.id, 'nvidia');
    assert.equal(cfg.providers[0]?.model, 'beta-model');
    assert.equal(cfg.providers[1]?.id, 'ollama');
    assert.equal(cfg.providers[1]?.priority, 2);
    assert.ok(out.some((l) => /Ping nvidia: OK/.test(l)));

    if (process.platform !== 'win32') {
      const st = await fs.stat(path.join(vaultDir, 'config.json'));
      assert.equal(st.mode & 0o777, 0o600);
    }

    // Manual model fallback when fetchModels fails with raw key leaked in HTTP body.
    const secret = 'nvapi-LeakedOnboardSecret9999';
    const vault2 = path.join(base, 'vault2');
    const io2 = makeIO(['11', '', secret, 'custom-manual-model', 'n']);
    const failFetch: typeof fetch = async (input) => {
      if (String(input).endsWith('/models')) {
        return new Response(`Invalid key ${secret}`, { status: 401 });
      }
      return new Response(JSON.stringify({ choices: [{ message: { content: 'ok' } }] }), { status: 200 });
    };
    const cfg2 = await runOnboarding(io2.io, { vaultDir: vault2, projectRoot, fetchImpl: failFetch });
    assert.equal(cfg2.providers[0]?.model, 'custom-manual-model');
    const combinedErr = io2.err.join('\n');
    assert.ok(combinedErr.includes('[REDACTED]'));
    assert.ok(!combinedErr.includes(secret), 'raw API key leaked in onboarding error');

    // Verifies runOnboarding routes API key prompt through io.askSecret when supplied.
    const askPrompts: string[] = [];
    const secretPrompts: string[] = [];
    const regularQueue = ['11', '', 'secret-model', 'n'];
    const secretIo: CliIO = {
      ask: async (p) => { askPrompts.push(p); return regularQueue.shift() ?? ''; },
      askSecret: async (p) => { secretPrompts.push(p); return 'nvapi-MaskedKey4321'; },
      print: () => {},
      error: () => {},
    };
    const vault3 = path.join(base, 'vault3');
    const cfg3 = await runOnboarding(secretIo, { vaultDir: vault3, projectRoot, fetchImpl: mockFetch });
    assert.equal(cfg3.providers[0]?.apiKey, 'nvapi-MaskedKey4321');
    assert.equal(secretPrompts.length, 1);
    assert.match(secretPrompts[0] ?? '', /API key/i);
    assert.ok(askPrompts.every((p) => !/API key/i.test(p)));
  });

  it('handleSlashCommand handles /mode, /undo, /providers, /resume, /help, /exit, and unknown commands', async () => {
    const base = await makeTempDir();
    const projectRoot = path.join(base, 'proj');
    const vaultDir = path.join(base, 'vault');
    await fs.mkdir(projectRoot, { recursive: true });

    const config = makeConfig({
      providers: [
        makeProvider({ id: 'p1', apiKey: 'nvapi-KeyAlpha1234', priority: 1 }),
        makeProvider({ id: 'p2', apiKey: 'gsk_KeyBeta5678', priority: 2 }),
      ],
    });
    await saveConfig(config, vaultDir, projectRoot);

    const { io, out, err } = makeIO([]);
    const ctx = { config, projectRoot, vaultDir, io };

    assert.equal((await handleSlashCommand('plain prompt', ctx)).handled, false);

    assert.equal((await handleSlashCommand('/mode loop', ctx)).handled, true);
    assert.equal((await loadConfig(vaultDir)).mode, 'loop');

    await writeNewFile(projectRoot, 'demo.txt', 'v1\n');
    await applyPatch(projectRoot, 'demo.txt', 'v1', 'v2');
    await handleSlashCommand('/undo', ctx);
    assert.equal(await fs.readFile(path.join(projectRoot, 'demo.txt'), 'utf8'), 'v1\n');
    await handleSlashCommand('/undo', ctx);
    await handleSlashCommand('/undo', ctx);
    assert.ok(out.some((l) => /Nothing to undo/.test(l)));

    await handleSlashCommand('/providers', ctx);
    const listText = out.join('\n');
    assert.ok(listText.includes('****1234'));
    assert.ok(listText.includes('****5678'));
    assert.ok(!listText.includes('nvapi-KeyAlpha1234'));
    assert.ok(!listText.includes('gsk_KeyBeta5678'));

    await handleSlashCommand('/providers remove p2', ctx);
    assert.equal((await loadConfig(vaultDir)).providers.length, 1);

    await handleSlashCommand('/resume', ctx);
    assert.ok(out.some((l) => /No saved checkpoint/.test(l)));

    const cp: CheckpointState = {
      id: 'cp-9',
      projectRoot,
      mode: 'loop',
      task: 'resume me',
      step: 3,
      messages: [],
      completedFiles: [],
      tokensUsed: { prompt: 1, completion: 1, total: 2 },
      updatedAt: '2026-01-01T00:00:00.000Z',
      status: 'paused',
    };
    await saveCheckpoint(cp, vaultDir);
    const resumeRes = await handleSlashCommand('/resume', ctx);
    assert.deepEqual(resumeRes.resumeCheckpoint, cp);

    await handleSlashCommand('/help', ctx);
    assert.ok(out.some((l) => /\/undo/.test(l)));
    assert.equal((await handleSlashCommand('/exit', ctx)).exit, true);

    await handleSlashCommand('/bogus', ctx);
    assert.ok(out.some((l) => /Unknown command "\/bogus"/.test(l)));
    assert.equal(err.length, 0);
  });

  it('runCli handles --help, --version, --non-interactive, and full orchestrator mode wiring (exit 0 and exit 1)', async () => {
    const base = await makeTempDir();
    const projectRoot = path.join(base, 'proj');
    const emptyVault = path.join(base, 'empty-vault');
    const readyVault = path.join(base, 'ready-vault');
    await fs.mkdir(projectRoot, { recursive: true });

    const helpIo = makeIO([]);
    assert.equal(await runCli(['--help'], helpIo.io, { vaultDir: emptyVault, projectRoot }), 0);
    assert.ok(helpIo.out.join('\n').includes('/providers'));

    const verIo = makeIO([]);
    assert.equal(await runCli(['--version'], verIo.io, { vaultDir: emptyVault, projectRoot }), 0);
    assert.equal(verIo.out[0], '0.2.1');

    const emptyIo = makeIO([]);
    assert.equal(await runCli(['--non-interactive'], emptyIo.io, { vaultDir: emptyVault, projectRoot }), 1);
    assert.match(emptyIo.err.join('\n'), /--setup/);

    await saveConfig(makeConfig(), readyVault, projectRoot);
    const readyIo = makeIO([]);
    assert.equal(await runCli(['--non-interactive'], readyIo.io, { vaultDir: readyVault, projectRoot }), 0);
    assert.match(readyIo.out.join('\n'), /\[nvidia\/llama-3\.1-70b \| auto \| 0\/6k tok \| undo:0\]/);

    const makeCard = (ok: boolean): OrchestratorScorecard => {
      const card: OrchestratorScorecard = {
        ok,
        checklist: { mustHaves: ['Auth module'], exclusions: ['No eval'], checks: ['Tests pass'] },
        requirementsVerified: ok ? 2 : 1,
        requirementsTotal: 2,
        securityFindingsFound: 1,
        securityFindingsPatched: ok ? 1 : 0,
        remainingScanFindings: [],
        buildTestStatus: ok ? 'passed' : 'failed',
        activeProvider: 'nvidia',
        fallbackCount: 1,
        tokensUsed: { prompt: 100, completion: 50, total: 150 },
        bouncerRoundsUsed: ok ? 0 : 2,
        filesChanged: ['src/auth.ts'],
        summary: '',
      };
      card.summary = formatScorecard(card);
      return card;
    };

    const taskIo = makeIO([]);
    let loopCalled = false;
    let orchTask = '';
    const code = await runCli(
      ['--mode', 'orchestrator', '--task', 'Build auth app'],
      taskIo.io,
      {
        vaultDir: readyVault,
        projectRoot,
        runLoop: async () => {
          loopCalled = true;
          throw new Error('runLoop must not be called in orchestrator mode');
        },
        runOrchestratorFn: async (opts) => {
          orchTask = opts.task;
          opts.onEvent?.('[Stage 0] Contract locked');
          return makeCard(true);
        },
      },
    );
    assert.equal(code, 0);
    assert.equal(loopCalled, false);
    assert.equal(orchTask, 'Build auth app');
    const outText = taskIo.out.join('\n');
    assert.ok(!outText.includes('lands in Phase 3'));
    assert.ok(outText.includes('=== sniper-cli Scorecard (PASS) ==='));
    assert.ok(outText.includes('Requirements Verified: 2/2'));
    assert.ok(outText.includes('Security Findings Patched: 1/1'));
    assert.ok(outText.includes('150/6k tok'));

    const failIo = makeIO([]);
    const failCode = await runCli(
      ['--mode', 'orchestrator', '--task', 'Broken auth app'],
      failIo.io,
      {
        vaultDir: readyVault,
        projectRoot,
        runOrchestratorFn: async () => makeCard(false),
      },
    );
    assert.equal(failCode, 1);
    assert.ok(failIo.out.join('\n').includes('=== sniper-cli Scorecard (FAIL) ==='));
  });
});
