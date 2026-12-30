import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { after, describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';
import { scanProjectZeroToken } from '../src/bouncer.js';
import { handleSlashCommand, runCli, runOnboarding, type CliIO } from '../src/index.js';
import { ImmortalShield, type ShieldEvent } from '../src/shield.js';
import {
  ActivitySpinner,
  confirmToggle,
  formatMenuLines,
  formatToolEvent,
  renderBox,
  renderFirewallCard,
  renderFooterBar,
  renderScorecardBox,
  renderWelcomeCard,
  selectMenu,
  supportsColor,
  visibleLen,
} from '../src/ui.js';
import {
  PRESET_PROVIDERS,
  collectVaultSecrets,
  fetchModels,
  loadConfig,
  saveConfig,
  type ProviderConfig,
  type SniperConfig,
} from '../src/vault.js';

const tempDirs: string[] = [];

async function makeTempDir(prefix = 'sniper-qa-v02-'): Promise<string> {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

function getRepoRoot(): string {
  const here = path.dirname(fileURLToPath(import.meta.url));
  const candidate = path.resolve(here, '..');
  return path.basename(candidate) === 'dist' ? path.resolve(candidate, '..') : candidate;
}

function makeIO(answers: string[]): { io: CliIO; out: string[]; err: string[] } {
  const q = [...answers];
  const out: string[] = [];
  const err: string[] = [];
  const io: CliIO = {
    ask: async () => q.shift() ?? '',
    print: (t) => out.push(t),
    error: (t) => err.push(t),
    isTTY: false,
  };
  return { io, out, err };
}

function assertAllLinesFit(text: string, maxWidth: number, label: string): void {
  for (const line of text.split('\n')) {
    const len = visibleLen(line);
    assert.ok(len <= maxWidth, `${label}: line exceeded ${maxWidth} cols (${len}): ${JSON.stringify(line)}`);
  }
}

after(async () => {
  await Promise.all(tempDirs.splice(0).map((d) => fs.rm(d, { recursive: true, force: true })));
});

describe('v0.2.0 Provider presets & Vault multi-protocol config', () => {
  it('defines 16 presets (14 cloud + 2 local) with expected protocols and preserved base URLs', () => {
    assert.equal(PRESET_PROVIDERS.length, 16);
    const cloud = PRESET_PROVIDERS.filter((p) => p.group === 'cloud');
    const local = PRESET_PROVIDERS.filter((p) => p.group === 'local');
    assert.equal(cloud.length, 14);
    assert.equal(local.length, 2);
    assert.deepEqual(local.map((p) => p.id), ['ollama', 'lmstudio']);

    const byId = new Map(PRESET_PROVIDERS.map((p) => [p.id, p]));
    assert.equal(byId.get('gemini')?.protocol, 'gemini');
    assert.equal(byId.get('anthropic')?.protocol, 'anthropic');
    assert.equal(byId.get('openai')?.protocol, 'openai');
    assert.equal(byId.get('nvidia')?.baseUrl, 'https://integrate.api.nvidia.com/v1');
    assert.equal(byId.get('openrouter')?.baseUrl, 'https://openrouter.ai/api/v1');
    assert.equal(byId.get('groq')?.baseUrl, 'https://api.groq.com/openai/v1');
    assert.equal(byId.get('ollama')?.baseUrl, 'http://localhost:11434/v1');
  });

  it('round-trips protocol & extraHeaders (0o600), extracts header secrets, and loads legacy configs without protocol', async () => {
    const base = await makeTempDir();
    const projectRoot = path.join(base, 'repo');
    const vaultDir = path.join(base, 'vault');
    await fs.mkdir(projectRoot, { recursive: true });

    const cfg: SniperConfig = {
      version: 1,
      mode: 'auto',
      maxRetries: 3,
      maxTokensBudget: 6000,
      providers: [
        {
          id: 'gem-1',
          name: 'Google Gemini',
          baseUrl: 'https://generativelanguage.googleapis.com/v1beta',
          protocol: 'gemini',
          apiKey: 'AIzaTestGeminiKey12345',
          model: 'gemini-2.5-flash',
          priority: 1,
          extraHeaders: { Authorization: 'Bearer ExtraBearerTok9876', 'X-Custom-Secret': 'HdrSecret5555' },
        },
        {
          id: 'legacy-openai',
          name: 'Legacy',
          baseUrl: 'https://api.example.test/v1',
          apiKey: 'sk-LegacyOpenAiKey1111',
          model: 'gpt-demo',
          priority: 2,
        },
      ],
    };

    await saveConfig(cfg, vaultDir, projectRoot);
    const loaded = await loadConfig(vaultDir);
    assert.equal(loaded.providers[0]?.protocol, 'gemini');
    assert.deepEqual(loaded.providers[0]?.extraHeaders, cfg.providers[0]?.extraHeaders);
    assert.equal(loaded.providers[1]?.id, 'legacy-openai');
    assert.equal(loaded.providers[1]?.protocol, undefined);

    if (process.platform !== 'win32') {
      const st = await fs.stat(path.join(vaultDir, 'config.json'));
      assert.equal(st.mode & 0o777, 0o600);
    }

    const secrets = collectVaultSecrets(loaded);
    assert.ok(secrets.includes('AIzaTestGeminiKey12345'));
    assert.ok(secrets.includes('Bearer ExtraBearerTok9876'));
    assert.ok(secrets.includes('ExtraBearerTok9876'));
    assert.ok(secrets.includes('HdrSecret5555'));
    assert.ok(secrets.includes('sk-LegacyOpenAiKey1111'));
  });
});

describe('Native Anthropic adapter', () => {
  it('fetchModels sends x-api-key, anthropic-version, extraHeaders, and scrubs HTTP errors', async () => {
    const key = 'sk-ant-TestAnthropicKey9999';
    const extra = 'AntExtraHdrSecret4444';
    const seen: { url: string; headers: Headers }[] = [];

    const models = await fetchModels(
      {
        baseUrl: 'https://api.anthropic.com/v1/',
        protocol: 'anthropic',
        apiKey: key,
        extraHeaders: { 'X-Proxy-Auth': extra },
      },
      async (input, init) => {
        seen.push({ url: String(input), headers: new Headers(init?.headers) });
        return new Response(JSON.stringify({ data: [{ id: 'claude-sonnet-demo' }, { id: 'claude-haiku-demo' }] }), { status: 200 });
      },
    );

    assert.deepEqual(models, ['claude-haiku-demo', 'claude-sonnet-demo']);
    assert.equal(seen[0]?.url, 'https://api.anthropic.com/v1/models');
    assert.equal(seen[0]?.headers.get('x-api-key'), key);
    assert.equal(seen[0]?.headers.get('anthropic-version'), '2023-06-01');
    assert.equal(seen[0]?.headers.get('x-proxy-auth'), extra);

    await assert.rejects(
      () => fetchModels(
        { baseUrl: 'https://api.anthropic.com', protocol: 'anthropic', apiKey: key, extraHeaders: { 'X-Proxy-Auth': extra } },
        async () => new Response(`Rejected ${key} and ${extra}`, { status: 401 }),
      ),
      (err: Error) => {
        assert.ok(err.message.includes('[REDACTED]'));
        assert.ok(!err.message.includes(key));
        assert.ok(!err.message.includes(extra));
        return true;
      },
    );
  });

  it('ImmortalShield.chat merges system, consecutive turns, parallel tool_results, converts tools/tool_use, and pings cleanly', async () => {
    const key = 'sk-ant-ChatSecretKey1234';
    let capturedUrl = '';
    let capturedHeaders = new Headers();
    let capturedBody: Record<string, unknown> = {};

    const provider: ProviderConfig = {
      id: 'ant',
      name: 'Anthropic',
      baseUrl: 'https://api.anthropic.com',
      protocol: 'anthropic',
      apiKey: key,
      model: 'claude-demo',
      priority: 1,
    };

    const shield = new ImmortalShield({
      providers: [provider],
      fetchImpl: async (input, init) => {
        capturedUrl = String(input);
        capturedHeaders = new Headers(init?.headers);
        capturedBody = JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>;
        return new Response(
          JSON.stringify({
            content: [
              { type: 'text', text: 'Checking file.' },
              { type: 'tool_use', id: 'tu_1', name: 'read', input: { path: 'a.ts' } },
            ],
            usage: { input_tokens: 42, output_tokens: 18 },
          }),
          { status: 200 },
        );
      },
    });

    const res = await shield.chat({
      messages: [
        { role: 'system', content: 'Rule A' },
        { role: 'system', content: 'Rule B' },
        { role: 'user', content: 'Part 1' },
        { role: 'user', content: 'Part 2' },
        {
          role: 'assistant',
          content: 'Running two reads',
          tool_calls: [
            { id: 'c1', type: 'function', function: { name: 'read', arguments: '{"path":"a.ts"}' } },
            { id: 'c2', type: 'function', function: { name: 'read', arguments: '{"path":"b.ts"}' } },
          ],
        },
        { role: 'tool', tool_call_id: 'c1', content: 'alpha' },
        { role: 'tool', tool_call_id: 'c2', content: 'beta' },
      ],
      tools: [{
        type: 'function',
        function: { name: 'read', description: 'Read file', parameters: { type: 'object', properties: { path: { type: 'string' } }, required: ['path'] } },
      }],
    });

    assert.equal(capturedUrl, 'https://api.anthropic.com/v1/messages');
    assert.equal(capturedHeaders.get('x-api-key'), key);
    assert.equal(capturedHeaders.get('anthropic-version'), '2023-06-01');
    assert.equal(capturedBody.system, 'Rule A\n\nRule B');

    const msgs = capturedBody.messages as Array<{ role: string; content: unknown }>;
    assert.equal(msgs.length, 3, 'consecutive user turns and parallel tool_results must merge');
    assert.equal(msgs[0]?.role, 'user');
    assert.deepEqual(msgs[0]?.content, [{ type: 'text', text: 'Part 1' }, { type: 'text', text: 'Part 2' }]);
    assert.equal(msgs[1]?.role, 'assistant');
    assert.equal(msgs[2]?.role, 'user');
    const tr = msgs[2]?.content as Array<{ type: string; tool_use_id: string }>;
    assert.equal(tr.length, 2);
    assert.equal(tr[0]?.type, 'tool_result');
    assert.equal(tr[0]?.tool_use_id, 'c1');
    assert.equal(tr[1]?.tool_use_id, 'c2');

    const antTools = capturedBody.tools as Array<{ name: string; input_schema: unknown }>;
    assert.equal(antTools[0]?.name, 'read');
    assert.ok(antTools[0]?.input_schema);

    assert.equal(res.content, 'Checking file.');
    assert.deepEqual(res.toolCalls, [{ id: 'tu_1', type: 'function', function: { name: 'read', arguments: '{"path":"a.ts"}' } }]);
    assert.deepEqual(res.usage, { prompt: 42, completion: 18, total: 60 });

    const ping = await shield.pingProvider(provider);
    assert.equal(ping.ok, true);
  });
});

describe('Native Gemini adapter', () => {
  it('fetchModels uses x-goog-api-key header (no ?key=), filters generateContent, and strips models/ prefix', async () => {
    const key = 'AIzaTestGeminiSecret7777';
    let seenUrl = '';
    let seenHeaders = new Headers();

    const models = await fetchModels(
      { baseUrl: 'https://generativelanguage.googleapis.com/v1beta', protocol: 'gemini', apiKey: key },
      async (input, init) => {
        seenUrl = String(input);
        seenHeaders = new Headers(init?.headers);
        return new Response(
          JSON.stringify({
            models: [
              { name: 'models/gemini-2.5-pro', supportedGenerationMethods: ['generateContent'] },
              { name: 'models/text-embedding-004', supportedGenerationMethods: ['embedContent'] },
              { name: 'models/gemini-2.5-flash', supportedGenerationMethods: ['generateContent', 'countTokens'] },
            ],
          }),
          { status: 200 },
        );
      },
    );

    assert.equal(seenUrl, 'https://generativelanguage.googleapis.com/v1beta/models');
    assert.ok(!seenUrl.includes('?key='), 'Gemini URL must never carry ?key=');
    assert.ok(!seenUrl.includes(key), 'Gemini URL must never contain raw API key');
    assert.equal(seenHeaders.get('x-goog-api-key'), key);
    assert.deepEqual(models, ['gemini-2.5-flash', 'gemini-2.5-pro']);
  });

  it('ImmortalShield.chat sends x-goog-api-key (never ?key=), sanitizes schema without dropping property names, round-trips functionCall/Response, and pings', async () => {
    const key = 'AIzaGeminiChatSecret8888';
    let seenUrl = '';
    let seenHeaders = new Headers();
    let seenBody: Record<string, unknown> = {};

    const provider: ProviderConfig = {
      id: 'gem',
      name: 'Google Gemini',
      baseUrl: 'https://generativelanguage.googleapis.com',
      protocol: 'gemini',
      apiKey: key,
      model: 'models/gemini-2.5-flash',
      priority: 1,
    };

    const shield = new ImmortalShield({
      providers: [provider],
      fetchImpl: async (input, init) => {
        seenUrl = String(input);
        seenHeaders = new Headers(init?.headers);
        seenBody = JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>;
        return new Response(
          JSON.stringify({
            candidates: [{
              content: {
                role: 'model',
                parts: [
                  { text: 'Calling tool.' },
                  { functionCall: { name: 'check_cfg', args: { strict: true } } },
                ],
              },
            }],
            usageMetadata: { promptTokenCount: 31, candidatesTokenCount: 19, totalTokenCount: 50 },
          }),
          { status: 200 },
        );
      },
    });

    const res = await shield.chat({
      messages: [
        { role: 'system', content: 'Be terse.' },
        { role: 'user', content: 'Check config' },
        {
          role: 'assistant',
          content: 'Checking',
          tool_calls: [{ id: 'g1', type: 'function', function: { name: 'check_cfg', arguments: '{"strict":true}' } }],
        },
        { role: 'tool', tool_call_id: 'g1', content: 'ok' },
      ],
      tools: [{
        type: 'function',
        function: {
          name: 'check_cfg',
          description: 'Validate config',
          parameters: {
            $schema: 'https://json-schema.org/draft/2020-12/schema',
            type: 'object',
            additionalProperties: false,
            properties: {
              strict: { type: 'boolean', const: true },
              default: { type: 'string' },
            },
          },
        },
      }],
    });

    assert.equal(seenUrl, 'https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash:generateContent');
    assert.ok(!seenUrl.includes('?key='), 'Gemini chat URL must never carry ?key=');
    assert.ok(!seenUrl.includes(key), 'Gemini chat URL must never contain raw API key');
    assert.equal(seenHeaders.get('x-goog-api-key'), key);
    assert.deepEqual(seenBody.systemInstruction, { parts: [{ text: 'Be terse.' }] });

    const tools = seenBody.tools as Array<{ functionDeclarations: Array<{ parameters: Record<string, unknown> }> }>;
    const params = tools[0]!.functionDeclarations[0]!.parameters;
    assert.equal('$schema' in params, false);
    assert.equal('additionalProperties' in params, false);
    const props = params.properties as Record<string, Record<string, unknown>>;
    assert.ok('strict' in props, 'property named strict inside properties must be preserved');
    assert.ok('default' in props, 'property named default inside properties must be preserved');
    assert.equal('const' in props.strict!, false, 'const keyword inside property schema must be stripped');

    const contents = seenBody.contents as Array<{ role: string; parts: Array<Record<string, unknown>> }>;
    assert.equal(contents[1]?.role, 'model');
    assert.deepEqual(contents[1]?.parts[1], { functionCall: { name: 'check_cfg', args: { strict: true } } });
    assert.equal(contents[2]?.role, 'user');
    assert.deepEqual(contents[2]?.parts[0], { functionResponse: { name: 'check_cfg', response: { content: 'ok' } } });

    assert.equal(res.content, 'Calling tool.');
    assert.deepEqual(res.toolCalls, [{ id: 'gem_1_check_cfg', type: 'function', function: { name: 'check_cfg', arguments: '{"strict":true}' } }]);
    assert.deepEqual(res.usage, { prompt: 31, completion: 19, total: 50 });

    const ping = await shield.pingProvider(provider);
    assert.equal(ping.ok, true);
  });
});

describe('Cross-protocol failover & custom onboarding', () => {
  it('fails over Gemini 429 (Retry-After) -> Anthropic 503 -> OpenAI 200 with zero leaked secrets', async () => {
    const gemKey = 'AIzaFailoverGemKey1111';
    const antKey = 'sk-ant-FailoverAntKey2222';
    const oaiKey = 'sk-FailoverOaiKey3333';
    const extraSecret = 'CustomHdrFailover4444';
    const events: ShieldEvent[] = [];
    const seenUrls: string[] = [];
    const seenBodies: string[] = [];

    const shield = new ImmortalShield({
      providers: [
        { id: 'gem', name: 'Gemini', baseUrl: 'https://generativelanguage.googleapis.com/v1beta', protocol: 'gemini', apiKey: gemKey, model: 'gemini-2.5-flash', priority: 1, extraHeaders: { 'X-Extra': extraSecret } },
        { id: 'ant', name: 'Anthropic', baseUrl: 'https://api.anthropic.com', protocol: 'anthropic', apiKey: antKey, model: 'claude-demo', priority: 2 },
        { id: 'oai', name: 'OpenAI', baseUrl: 'https://api.openai.com/v1', protocol: 'openai', apiKey: oaiKey, model: 'gpt-demo', priority: 3 },
      ],
      onEvent: (e) => events.push(e),
      fetchImpl: async (input, init) => {
        const url = String(input);
        seenUrls.push(url);
        seenBodies.push(String(init?.body ?? ''));
        if (url.includes('generativelanguage')) {
          return new Response(`rate limit ${gemKey}`, { status: 429, headers: { 'Retry-After': '1' } });
        }
        if (url.includes('anthropic')) {
          return new Response(`overloaded ${antKey}`, { status: 503 });
        }
        return new Response(
          JSON.stringify({ choices: [{ message: { content: 'recovered via openai' } }], usage: { prompt_tokens: 5, completion_tokens: 4, total_tokens: 9 } }),
          { status: 200 },
        );
      },
    });

    const res = await shield.chat({
      messages: [{ role: 'user', content: `hi ${gemKey} ${antKey} ${extraSecret}` }],
    });

    assert.equal(res.providerId, 'oai');
    assert.equal(res.content, 'recovered via openai');
    assert.equal(res.fallbackCount, 2);
    assert.equal(seenUrls.length, 3);
    assert.ok(seenUrls[0]?.includes('generativelanguage') && !seenUrls[0].includes('?key='));
    assert.ok(seenUrls[1]?.includes('/v1/messages'));
    assert.ok(seenUrls[2]?.includes('/chat/completions'));

    const allOutbound = seenBodies.join('\n');
    const allEvents = JSON.stringify(events);
    for (const secret of [gemKey, antKey, oaiKey, extraSecret]) {
      assert.ok(!allOutbound.includes(secret), `leaked secret in outbound body: ${secret}`);
      assert.ok(!allEvents.includes(secret), `leaked secret in shield events: ${secret}`);
    }
  });

  it('onboards Custom Endpoint (17) with gemini protocol and persists protocol: gemini', async () => {
    const base = await makeTempDir();
    const projectRoot = path.join(base, 'app');
    const vaultDir = path.join(base, 'vault');
    await fs.mkdir(projectRoot, { recursive: true });

    const { io } = makeIO([
      '17', // Custom Endpoint (16 presets + 1)
      'gemini', // protocol
      'https://gemini-proxy.example.test/v1beta',
      'AIzaCustomProxyKey5555',
      '1', // select first model
      'n', // done
    ]);

    const cfg = await runOnboarding(io, {
      vaultDir,
      projectRoot,
      fetchImpl: async (input, init) => {
        const url = String(input);
        const hdrs = new Headers(init?.headers);
        assert.ok(!url.includes('?key='));
        assert.equal(hdrs.get('x-goog-api-key'), 'AIzaCustomProxyKey5555');
        if (url.endsWith('/models')) {
          return new Response(JSON.stringify({ models: [{ name: 'models/gemini-proxy-1', supportedGenerationMethods: ['generateContent'] }] }), { status: 200 });
        }
        return new Response(JSON.stringify({ candidates: [{ content: { parts: [{ text: 'ok' }] } }] }), { status: 200 });
      },
    });

    assert.equal(cfg.providers.length, 1);
    assert.equal(cfg.providers[0]?.protocol, 'gemini');
    assert.equal(cfg.providers[0]?.model, 'gemini-proxy-1');
    const loaded = await loadConfig(vaultDir);
    assert.equal(loaded.providers[0]?.protocol, 'gemini');
  });
});

describe('Responsive Terminal UI (src/ui.ts)', () => {
  it('obeys visibleLen(line) <= width at both 42-col (Termux) and 100-col (desktop)', () => {
    const longCwd = '/home/developer/very/deeply/nested/workspace/super-long-project-directory-name';
    for (const width of [42, 100]) {
      assertAllLinesFit(
        renderWelcomeCard({
          version: '0.2.0',
          provider: 'openrouter',
          model: 'meta-llama/llama-3.3-70b-instruct:free',
          protocol: 'gemini',
          mode: 'orchestrator',
          cwd: longCwd,
          width,
          color: true,
          mcpCount: 3,
        }),
        width,
        `renderWelcomeCard(${width})`,
      );
      assertAllLinesFit(
        renderBox('A very long box title that definitely exceeds mobile Termux width', ['word '.repeat(25)], { width, color: true, tone: 'accent' }),
        width,
        `renderBox(${width})`,
      );
      assertAllLinesFit(
        renderFooterBar({
          provider: 'openrouter',
          model: 'some-extremely-long-free-model-identifier-v3',
          protocol: 'anthropic',
          mode: 'orchestrator',
          tokensUsed: 4250,
          tokenBudget: 6000,
          backupCount: 7,
          mcpCount: 2,
          width,
          color: true,
        }),
        width,
        `renderFooterBar(${width})`,
      );
      assertAllLinesFit(
        formatToolEvent('patch', 'src/very/deeply/nested/component/authentication/handler.ts', 'Applied surgical replacement across multiple lines\nVerification command exited cleanly with zero errors.', { ok: true, width, color: true }),
        width,
        `formatToolEvent(${width})`,
      );
      assertAllLinesFit(
        renderFirewallCard({
          risk: 'high',
          command: 'rm -rf ./build ./dist ./tmp/very-long-cache-directory-name',
          reasons: ['Recursive deletion requested inside workspace folder'],
          width,
          color: true,
        }),
        width,
        `renderFirewallCard(${width})`,
      );
      assertAllLinesFit(
        renderScorecardBox(['Requirements Verified: 5/5', 'Security Findings Patched: 3/3 (remaining: 0)', 'Provider: gemini/gemini-2.5-flash (fallbacks: 1)'], true, { width, color: true }),
        width,
        `renderScorecardBox(${width})`,
      );
      const menu = formatMenuLines(
        'Select a provider with a long descriptive prompt header',
        [
          { value: 'gemini', label: 'Google Gemini', hint: 'native generateContent protocol', group: 'Cloud Providers' },
          { value: 'ollama', label: 'Ollama Local Inference Server', hint: 'localhost:11434', group: 'Local Providers' },
        ],
        { cursor: 0, query: 'gem', pageSize: 1 },
        { width, color: true },
      );
      assertAllLinesFit(menu.join('\n'), width, `formatMenuLines(${width})`);
    }
  });

  it('honors NO_COLOR, FORCE_COLOR, override, and emits zero ANSI when color is false', () => {
    const prevNoColor = process.env.NO_COLOR;
    const prevForce = process.env.FORCE_COLOR;
    try {
      delete process.env.FORCE_COLOR;
      process.env.NO_COLOR = '1';
      assert.equal(supportsColor(), false);
      assert.equal(supportsColor(true), true);
      process.env.FORCE_COLOR = '1';
      assert.equal(supportsColor(), true);
      assert.equal(supportsColor(false), false);

      const plain = [
        renderWelcomeCard({ version: '0.2.0', provider: 'p', model: 'm', mode: 'auto', cwd: '/repo', width: 42, color: false }),
        renderFooterBar({ provider: 'p', model: 'm', mode: 'auto', tokensUsed: 1, tokenBudget: 10, backupCount: 0, width: 42, color: false }),
        formatToolEvent('read', 'a.ts', 'ok', { ok: true, width: 42, color: false }),
      ].join('\n');
      assert.ok(!plain.includes('\x1b['));
    } finally {
      if (prevNoColor === undefined) delete process.env.NO_COLOR; else process.env.NO_COLOR = prevNoColor;
      if (prevForce === undefined) delete process.env.FORCE_COLOR; else process.env.FORCE_COLOR = prevForce;
    }
  });

  it('selectMenu & confirmToggle non-TTY fallbacks cover index/label/value/default/cancel/empty', async () => {
    const opts = [
      { value: 'opt-a', label: 'Alpha Option' },
      { value: 'opt-b', label: 'Beta Option' },
    ];
    assert.equal(await selectMenu('Empty', [], makeIO([]).io), null);
    assert.equal(await selectMenu('Pick', opts, makeIO(['2']).io), 'opt-b');
    assert.equal(await selectMenu('Pick', opts, makeIO(['Alpha Option']).io), 'opt-a');
    assert.equal(await selectMenu('Pick', opts, makeIO(['opt-b']).io), 'opt-b');
    assert.equal(await selectMenu('Pick', opts, makeIO(['']).io, { defaultIndex: 1 }), 'opt-b');
    assert.equal(await selectMenu('Pick', opts, makeIO(['q']).io), null);
    assert.equal(await selectMenu('Pick', opts, makeIO(['cancel']).io), null);
    assert.equal(await selectMenu('Pick', opts, makeIO(['99']).io), null);

    for (const yes of ['y', 'YES', 'allow']) {
      assert.equal(await confirmToggle('Run?', makeIO([yes]).io), true);
    }
    for (const no of ['n', '', 'maybe']) {
      assert.equal(await confirmToggle('Run?', makeIO([no]).io), false);
    }
  });

  it('ActivitySpinner writes 0 bytes when disabled/non-TTY and emits braille + clears cleanly on TTY', () => {
    const offBuf: string[] = [];
    const off = new ActivitySpinner({ stream: { write: (s) => offBuf.push(s), isTTY: true }, enabled: false });
    off.start('Thinking');
    off.update('Still thinking');
    off.succeed('Done');
    off.fail('Failed');
    off.stop();
    assert.equal(offBuf.length, 0);

    const nonTtyBuf: string[] = [];
    const nonTty = new ActivitySpinner({ stream: { write: (s) => nonTtyBuf.push(s), isTTY: false } });
    nonTty.start('Thinking');
    nonTty.stop();
    assert.equal(nonTtyBuf.length, 0);

    const ttyBuf: string[] = [];
    const tty = new ActivitySpinner({ stream: { write: (s) => ttyBuf.push(s), isTTY: true }, color: false, width: 42 });
    tty.start('Working');
    tty.update('Almost done');
    tty.succeed('Finished');
    tty.fail('Oops');
    const joined = ttyBuf.join('');
    assert.match(joined, /[◐◓◑◒]/);
    assert.ok(joined.includes('\r\x1b[2K'));
    assert.ok(joined.includes('✓ Finished'));
    assert.ok(joined.includes('× Oops'));
  });

  it('CLI -p / --print / --non-interactive emit zero welcome card, zero braille frames, and zero ANSI escapes', async () => {
    const base = await makeTempDir();
    const projectRoot = path.join(base, 'proj');
    const vaultDir = path.join(base, 'vault');
    await fs.mkdir(projectRoot, { recursive: true });
    await saveConfig({
      version: 1,
      mode: 'fast',
      maxRetries: 1,
      maxTokensBudget: 6000,
      providers: [{ id: 'p', name: 'P', baseUrl: 'https://p.test/v1', apiKey: 'sk-TestPipeKey1234', model: 'm', priority: 1 }],
    }, vaultDir, projectRoot);

    for (const args of [['--non-interactive'], ['-p', 'check'], ['--print', 'check']]) {
      const { io, out, err } = makeIO([]);
      const code = await runCli(args, io, {
        vaultDir,
        projectRoot,
        runLoop: async (opts) => ({
          ok: true, summary: 'plain result', steps: 1, retriesUsed: 0, filesChanged: [], testStatus: 'skipped',
          tokensUsed: { prompt: 5, completion: 5, total: 10 },
          checkpoint: { id: 'c', projectRoot, mode: opts.mode, task: opts.task, step: 1, messages: [], completedFiles: [], tokensUsed: { prompt: 5, completion: 5, total: 10 }, updatedAt: '', status: 'completed' },
        }),
      });
      assert.equal(code, 0);
      const combined = [...out, ...err].join('\n');
      assert.ok(!combined.includes('▄▀▀▀▄') && !combined.includes('▄▀▄▄▄▀▄'), `mascot header leaked for ${args.join(' ')}`);
      assert.ok(!/[◐◓◑◒]/.test(combined), `spinner frame leaked for ${args.join(' ')}`);
      assert.ok(!combined.includes('\x1b['), `ANSI escape leaked for ${args.join(' ')}`);
    }
  });

  it('v0.4.1 launches cleanly without setup wall, renders borderless 3-line mascot & compact footer, and sorts /connect A-Z', async () => {
    const hero = renderWelcomeCard({ version: '0.4.1', mode: 'auto', cwd: '/repo/app', width: 42, color: false });
    const heroLines = hero.split('\n');
    assert.equal(heroLines.length, 3);
    assert.ok(!/[╭│╰]/.test(hero), 'hero must be borderless with zero box characters');
    assert.ok(!hero.includes('API Mode'), 'hero must not contain API Mode');
    assert.ok(heroLines[0]?.startsWith('   ▄▀▀▀▄ ') && heroLines[0]?.includes('sniper-cli v0.4.1'));
    assert.ok(heroLines[1]?.startsWith('  █ ▄ ▄ █') && heroLines[1]?.includes('Not connected · /connect'));
    assert.ok(heroLines[2]?.startsWith('   ▀▀▀▀▀ ') && heroLines[2]?.includes('/repo/app'));
    assertAllLinesFit(hero, 42, 'hero(42)');

    const footer = renderFooterBar({ mode: 'auto', tokensUsed: 120, tokenBudget: 6000, backupCount: 0, width: 42, color: false });
    assert.equal(footer, 'auto · 120/6kt · /help');

    const base = await makeTempDir();
    const projectRoot = path.join(base, 'app');
    const vaultDir = path.join(base, 'empty-vault');
    await fs.mkdir(projectRoot, { recursive: true });

    const out: string[] = [];
    const err: string[] = [];
    const queue = ['hello before connect', '/exit'];
    const ttyIo: CliIO = {
      isTTY: true,
      ask: async () => queue.shift() ?? '/exit',
      print: (t) => out.push(t),
      error: (t) => err.push(t),
    };
    const code = await runCli([], ttyIo, { vaultDir, projectRoot });
    assert.equal(code, 0);
    assert.ok(out.some((l) => l.includes('Not connected') && l.includes('/connect')));
    assert.ok(err.some((l) => l.includes('No provider connected — run /connect to pick one.')));

    // Verify /connect non-TTY provider list is strictly sorted A-Z with Custom Provider last.
    const cfg = await loadConfig(vaultDir);
    const listOut: string[] = [];
    const listQueue = ['1', 'https://api.example.test', 'sk-ant-Test1234', 'manual-model', 'n'];
    const listIo: CliIO = {
      isTTY: false,
      ask: async () => listQueue.shift() ?? '',
      print: (t) => listOut.push(t),
      error: (t) => listOut.push(t),
    };
    await handleSlashCommand('/connect', {
      config: cfg, projectRoot, vaultDir, io: listIo,
      fetchImpl: async (url) => String(url).endsWith('/models')
        ? new Response(JSON.stringify({ data: [] }), { status: 200 })
        : new Response(JSON.stringify({ content: [{ type: 'text', text: 'ok' }] }), { status: 200 }),
    });
    const numbered = listOut.filter((l) => /^\s+\d+\) /.test(l)).map((l) => l.trim());
    assert.equal(numbered.length, 17);
    assert.ok(numbered[0]?.startsWith('1) Anthropic '));
    assert.ok(numbered[15]?.startsWith('16) xAI Grok '));
    assert.equal(numbered[16], '17) Custom Provider');
    assert.equal(cfg.providers[0]?.id, 'anthropic');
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
