import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { after, describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';
import { scanProjectZeroToken } from '../src/bouncer.js';
import {
  expandAtMentions,
  handleSlashCommand,
  runCli,
  type CliIO,
  type SlashContext,
} from '../src/index.js';
import { parseActionFromResponse, runAgentLoop } from '../src/loop.js';
import { McpManager } from '../src/mcp.js';
import { runOrchestrator } from '../src/orchestrator.js';
import {
  globFiles,
  grepRepo,
  loadCustomCommands,
  loadProjectMemory,
} from '../src/search.js';
import { estimateMessagesTokens, type ChatResponse } from '../src/shield.js';
import {
  collectVaultSecrets,
  loadCheckpoint,
  loadConfig,
  saveCheckpoint,
  saveConfig,
  type ChatMessage,
  type CheckpointState,
  type McpServerConfig,
  type SniperConfig,
} from '../src/vault.js';

const tempDirs: string[] = [];

async function makeTempDir(prefix = 'sniper-qa-p4-'): Promise<string> {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

function getRepoRoot(): string {
  const here = path.dirname(fileURLToPath(import.meta.url));
  const candidate = path.resolve(here, '..');
  return path.basename(candidate) === 'dist' ? path.resolve(candidate, '..') : candidate;
}

function makeIO(answers: string[], secretAnswers: string[] = []): {
  io: CliIO; out: string[]; err: string[]; secretPrompts: string[];
} {
  const q = [...answers];
  const sq = [...secretAnswers];
  const out: string[] = [];
  const err: string[] = [];
  const secretPrompts: string[] = [];
  const io: CliIO = {
    ask: async () => q.shift() ?? '',
    askSecret: async (p) => { secretPrompts.push(p); return sq.shift() ?? ''; },
    print: (t) => out.push(t),
    error: (t) => err.push(t),
  };
  return { io, out, err, secretPrompts };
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
      apiKey: 'nvapi-ProviderSecret9999',
      model: 'mock-model',
      priority: 1,
      enabled: true,
    }],
    ...overrides,
  };
}

function makeResp(partial: Partial<ChatResponse> & Pick<ChatResponse, 'content'>): ChatResponse {
  return {
    providerId: 'mock',
    model: 'mock-model',
    usage: { prompt: 10, completion: 5, total: 15 },
    fallbackCount: 0,
    ...partial,
  };
}

async function writeMockStdioServer(dir: string): Promise<string> {
  const scriptPath = path.join(dir, 'mock-mcp.mjs');
  const script = [
    "import readline from 'node:readline';",
    "const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });",
    "const envSecret = process.env.MCP_SECRET ?? '';",
    "rl.on('line', (line) => {",
    "  if (!line.trim()) return;",
    "  const msg = JSON.parse(line);",
    "  if (msg.method === 'initialize') {",
    "    process.stdout.write(JSON.stringify({ jsonrpc: '2.0', id: msg.id, result: { protocolVersion: '2024-11-05', capabilities: {}, serverInfo: { name: 'mock', version: '1.0' } } }) + '\\n');",
    "  } else if (msg.method === 'tools/list') {",
    "    process.stdout.write(JSON.stringify({ jsonrpc: '2.0', id: msg.id, result: { tools: [{ name: 'echo', description: 'Echo input', inputSchema: { type: 'object', properties: { text: { type: 'string' } } } }] } }) + '\\n');",
    "  } else if (msg.method === 'tools/call') {",
    "    const text = String(msg.params?.arguments?.text ?? '');",
    "    process.stdout.write(JSON.stringify({ jsonrpc: '2.0', id: msg.id, result: { content: [{ type: 'text', text: `echo:${text}|env:${envSecret}` }] } }) + '\\n');",
    "  }",
    "});",
  ].join('\n');
  await fs.writeFile(scriptPath, script, 'utf8');
  return scriptPath;
}

after(async () => {
  await Promise.all(tempDirs.splice(0).map((d) => fs.rm(d, { recursive: true, force: true })));
});

describe('MCP Manager (stdio & http)', () => {
  it('connects to real local stdio MCP server, scrubs secrets outbound/inbound, enforces Firewall & trusted bypass, and closes cleanly', async () => {
    const dir = await makeTempDir();
    const serverScript = await writeMockStdioServer(dir);
    const envSecret = 'McpEnvSecretVal8888';
    const extraSecret = 'OutboundArgSecret7777';

    const untrustedMgr = new McpManager({
      servers: {
        local: { transport: 'stdio', command: process.execPath, args: [serverScript], env: { MCP_SECRET: envSecret }, trusted: false },
      },
      extraSecrets: [extraSecret],
      confirm: async () => false,
    });

    try {
      const tools = await untrustedMgr.connectAll();
      assert.equal(tools.length, 1);
      assert.equal(tools[0]?.fullName, 'mcp:local:echo');
      assert.equal(tools[0]?.trusted, false);

      const denied = await untrustedMgr.callTool('mcp:local:echo', { text: 'blocked' });
      assert.equal(denied.ok, false);
      assert.equal(denied.blocked, true);
      assert.equal(denied.deniedByUser, true);

      const allowed = await untrustedMgr.callTool(
        'mcp:local:echo',
        { text: `hi ${extraSecret}` },
        { confirm: async () => true },
      );
      assert.equal(allowed.ok, true);
      assert.ok(!allowed.content.includes(extraSecret), 'outbound secret must be scrubbed');
      assert.ok(!allowed.content.includes(envSecret), 'inbound env secret must be scrubbed');
      assert.equal(allowed.content, 'echo:hi [REDACTED]|env:[REDACTED]');
    } finally {
      await untrustedMgr.closeAll();
    }

    const trustedMgr = new McpManager({
      servers: {
        local: { transport: 'stdio', command: process.execPath, args: [serverScript], env: { MCP_SECRET: envSecret }, trusted: true },
      },
      confirm: async () => { throw new Error('confirm must not be called for trusted server'); },
    });
    try {
      await trustedMgr.connectAll();
      const res = await trustedMgr.callTool('mcp:local:echo', { text: 'safe' });
      assert.equal(res.ok, true);
      assert.equal(res.content, 'echo:safe|env:[REDACTED]');
    } finally {
      await trustedMgr.closeAll();
    }
  });

  it('handles HTTP JSON, SSE data responses, Mcp-Session-Id reuse, scrubbed HTTP errors, and offline warnings', async () => {
    const token = 'HttpBearerSecret6543';
    const seenSessionIds: Array<string | null> = [];
    let callIdx = 0;

    const mockFetch: typeof fetch = async (_input, init) => {
      const hdrs = new Headers(init?.headers);
      seenSessionIds.push(hdrs.get('mcp-session-id'));
      const body = JSON.parse(String(init?.body ?? '{}')) as { id?: number; method?: string };
      callIdx += 1;

      if (body.method === 'initialize') {
        return new Response(
          JSON.stringify({ jsonrpc: '2.0', id: body.id, result: { protocolVersion: '2024-11-05' } }),
          { status: 200, headers: { 'content-type': 'application/json', 'mcp-session-id': 'sess-42' } },
        );
      }
      if (body.method === 'notifications/initialized') {
        return new Response('', { status: 202 });
      }
      if (body.method === 'tools/list') {
        const sse = `event: message\ndata: ${JSON.stringify({ jsonrpc: '2.0', id: body.id, result: { tools: [{ name: 'ping', description: 'Ping' }] } })}\n\n`;
        return new Response(sse, { status: 200, headers: { 'content-type': 'text/event-stream' } });
      }
      if (body.method === 'tools/call') {
        if (callIdx === 4) {
          return new Response(`Denied token ${token}`, { status: 401 });
        }
        return new Response(
          JSON.stringify({ jsonrpc: '2.0', id: body.id, result: { content: [{ type: 'text', text: 'pong' }] } }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        );
      }
      return new Response('unexpected', { status: 500 });
    };

    const warnings: string[] = [];
    const mgr = new McpManager({
      servers: {
        remote: {
          transport: 'http',
          url: 'https://mcp.example.test/rpc/',
          headers: { Authorization: `Bearer ${token}` },
          trusted: true,
        },
        offline: {
          transport: 'http',
          url: 'https://offline.example.test/rpc',
          trusted: true,
        },
      },
      fetchImpl: async (input, init) => {
        if (String(input).includes('offline.example.test')) throw new Error(`connect refused ${token}`);
        return mockFetch(input, init);
      },
      onWarning: (msg) => warnings.push(msg),
    });

    try {
      const tools = await mgr.connectAll();
      assert.equal(tools.length, 1);
      assert.equal(tools[0]?.fullName, 'mcp:remote:ping');
      assert.equal(warnings.length, 1);
      assert.ok(warnings[0]?.includes('offline'));
      assert.ok(!warnings[0]?.includes(token));

      assert.equal(seenSessionIds[0], null);
      assert.equal(seenSessionIds[1], 'sess-42');
      assert.equal(seenSessionIds[2], 'sess-42');

      const errRes = await mgr.callTool('mcp:remote:ping', {});
      assert.equal(errRes.ok, false);
      assert.ok(errRes.error?.includes('[REDACTED]'));
      assert.ok(!errRes.error?.includes(token));

      const okRes = await mgr.callTool('mcp:remote:ping', {});
      assert.equal(okRes.ok, true);
      assert.equal(okRes.content, 'pong');
    } finally {
      await mgr.closeAll();
    }
  });
});

describe('Vault MCP config & secret collection', () => {
  it('round-trips mcpServers with 0o600 and extracts MCP env, headers, and bare Bearer tokens', async () => {
    const base = await makeTempDir();
    const projectRoot = path.join(base, 'repo');
    const vaultDir = path.join(base, 'vault');
    await fs.mkdir(projectRoot, { recursive: true });

    const mcpServers: Record<string, McpServerConfig> = {
      fs: {
        transport: 'stdio',
        command: 'node',
        args: ['server.js'],
        env: { DB_TOKEN: 'DbSecretAlpha1234' },
        trusted: true,
      },
      api: {
        transport: 'http',
        url: 'https://mcp.example.test',
        headers: { Authorization: 'Bearer BareBearerToken5678', 'X-Api-Key': 'HeaderKey9999' },
        trusted: false,
      },
    };

    const cfg = makeConfig({ mcpServers });
    await saveConfig(cfg, vaultDir, projectRoot);
    const loaded = await loadConfig(vaultDir);
    assert.deepEqual(loaded.mcpServers, mcpServers);

    if (process.platform !== 'win32') {
      const st = await fs.stat(path.join(vaultDir, 'config.json'));
      assert.equal(st.mode & 0o777, 0o600);
    }

    const secrets = collectVaultSecrets(loaded);
    assert.ok(secrets.includes('nvapi-ProviderSecret9999'));
    assert.ok(secrets.includes('DbSecretAlpha1234'));
    assert.ok(secrets.includes('Bearer BareBearerToken5678'));
    assert.ok(secrets.includes('BareBearerToken5678'));
    assert.ok(secrets.includes('HeaderKey9999'));
  });
});

describe('Search & Project Context (src/search.ts)', () => {
  it('globFiles handles ** and {a,b}, ignores build/git/node_modules/binaries, and blocks symlink escapes', async () => {
    const base = await makeTempDir();
    const root = path.join(base, 'proj');
    const outside = path.join(base, 'outside.ts');
    await fs.writeFile(outside, 'export const leak = 1;\n', 'utf8');
    await fs.mkdir(path.join(root, 'src', 'sub'), { recursive: true });
    await fs.mkdir(path.join(root, 'node_modules', 'pkg'), { recursive: true });
    await fs.mkdir(path.join(root, 'dist'), { recursive: true });
    await fs.mkdir(path.join(root, '.git'), { recursive: true });

    await fs.writeFile(path.join(root, 'src', 'a.ts'), 'export const a = 1;\n', 'utf8');
    await fs.writeFile(path.join(root, 'src', 'sub', 'b.tsx'), 'export const b = 2;\n', 'utf8');
    await fs.writeFile(path.join(root, 'src', 'logo.png'), Buffer.from([0x89, 0x50, 0x4e, 0x47]));
    await fs.writeFile(path.join(root, 'node_modules', 'pkg', 'x.ts'), 'export const x = 1;\n', 'utf8');
    await fs.writeFile(path.join(root, 'dist', 'd.ts'), 'export const d = 1;\n', 'utf8');
    await fs.writeFile(path.join(root, '.git', 'g.ts'), 'export const g = 1;\n', 'utf8');
    if (process.platform !== 'win32') {
      await fs.symlink(outside, path.join(root, 'src', 'escape.ts'));
    }

    const res = await globFiles(root, 'src/**/*.{ts,tsx}');
    assert.deepEqual(res.matches, ['src/a.ts', 'src/sub/b.tsx']);
    assert.equal(res.truncated, false);
  });

  it('grepRepo supports literal, regex, ignoreCase, skips binary/>1MB files, trims line length, and respects maxMatches', async () => {
    const dir = await makeTempDir();
    await fs.writeFile(
      path.join(dir, 'code.ts'),
      `const needle = 1;\nconst NEEDLE = "${'x'.repeat(240)}";\nconst match123 = 2;\nconst match456 = 3;\n`,
      'utf8',
    );
    await fs.writeFile(path.join(dir, 'bin.dat'), Buffer.from([65, 0, 66, 110, 101, 101, 100, 108, 101]));
    await fs.writeFile(path.join(dir, 'huge.txt'), `needle\n${'a'.repeat(1024 * 1024 + 16)}`);

    const lit = await grepRepo(dir, 'needle', { ignoreCase: true, maxLineLen: 50 });
    assert.equal(lit.filesSearched, 1);
    assert.equal(lit.matches.length, 2);
    assert.equal(lit.matches[0]?.line, 1);
    assert.ok((lit.matches[1]?.text.length ?? 0) <= 50);
    assert.ok(lit.matches[1]?.text.endsWith('...'));

    const re = await grepRepo(dir, 'match\\d+', { isRegex: true, maxMatches: 1 });
    assert.equal(re.matches.length, 1);
    assert.equal(re.truncated, true);
    assert.equal(re.matches[0]?.line, 3);
  });

  it('loadProjectMemory combines global+project SNIPER.md and scrubs secrets before truncating', async () => {
    const base = await makeTempDir();
    const vaultDir = path.join(base, 'vault');
    const projectRoot = path.join(base, 'proj');
    await fs.mkdir(vaultDir, { recursive: true });
    await fs.mkdir(projectRoot, { recursive: true });

    const secret = 'nvapi-MemorySecretKey7777';
    await fs.writeFile(path.join(vaultDir, 'SNIPER.md'), `Global rule with ${secret}\n`, 'utf8');
    await fs.writeFile(path.join(projectRoot, 'SNIPER.md'), 'Project rule: keep functions small.\n' + 'z'.repeat(200), 'utf8');

    const mem = await loadProjectMemory(projectRoot, { vaultDir, maxChars: 120 });
    assert.equal(mem.sources.length, 2);
    assert.equal(mem.truncated, true);
    assert.ok(mem.content.includes('[REDACTED]'));
    assert.ok(!mem.content.includes(secret));
    assert.ok(!mem.content.includes('nvapi-'));
  });

  it('loadCustomCommands overrides global with project, strips frontmatter, scrubs secrets, and skips invalid names', async () => {
    const base = await makeTempDir();
    const vaultDir = path.join(base, 'vault');
    const projectRoot = path.join(base, 'proj');
    await fs.mkdir(path.join(vaultDir, 'commands'), { recursive: true });
    await fs.mkdir(path.join(projectRoot, '.sniper', 'commands'), { recursive: true });

    const secret = 'sk-proj-CommandSecret8888';
    await fs.writeFile(path.join(vaultDir, 'commands', 'review.md'), '---\ndescription: Global review\n---\nGlobal {{args}}', 'utf8');
    await fs.writeFile(path.join(vaultDir, 'commands', 'onlyglobal.md'), '# Global helper\nDo global work', 'utf8');
    await fs.writeFile(
      path.join(projectRoot, '.sniper', 'commands', 'review.md'),
      `---\ndescription: Project review ${secret}\n---\nReview {{args}} without ${secret}`,
      'utf8',
    );
    await fs.writeFile(path.join(projectRoot, '.sniper', 'commands', 'bad name.md'), 'skip me', 'utf8');

    const cmds = await loadCustomCommands(projectRoot, { vaultDir });
    assert.equal(cmds.has('bad name'), false);
    assert.equal(cmds.get('onlyglobal')?.source, 'global');
    const rev = cmds.get('review');
    assert.ok(rev);
    assert.equal(rev.source, 'project');
    assert.ok(!rev.description.includes(secret));
    assert.ok(!rev.template.includes(secret));
    assert.ok(rev.template.includes('{{args}}'));
  });
});

describe('Loop upgrade & read-only /plan mode', () => {
  it('parseActionFromResponse parses glob, grep, mcp:srv:tool, and mcp__srv__tool (native + JSON fallback)', () => {
    assert.deepEqual(parseActionFromResponse({ content: '{"tool":"glob","pattern":"src/**/*.ts"}' }), { tool: 'glob', pattern: 'src/**/*.ts' });
    assert.deepEqual(parseActionFromResponse({ content: '{"tool":"grep","query":"foo","glob":"*.ts","ignoreCase":true}' }), { tool: 'grep', query: 'foo', glob: '*.ts', ignoreCase: true });
    assert.deepEqual(
      parseActionFromResponse({
        content: '',
        toolCalls: [{ function: { name: 'mcp__srv__lookup', arguments: '{"id":7}' } }],
      }),
      { tool: 'mcp', fullName: 'mcp:srv:lookup', args: { id: 7 } },
    );
    assert.deepEqual(
      parseActionFromResponse({ content: '```json\n{"tool":"mcp:srv:lookup","args":{"id":9}}\n```' }),
      { tool: 'mcp', fullName: 'mcp:srv:lookup', args: { id: 9 } },
    );
  });

  it('planOnly: true blocks patch/write_new/run/untrusted MCP, allows read/glob/grep/trusted MCP, and returns plan', async () => {
    const base = await makeTempDir();
    const projectRoot = path.join(base, 'proj');
    const vaultDir = path.join(base, 'vault');
    await fs.mkdir(projectRoot, { recursive: true });
    await fs.writeFile(path.join(projectRoot, 'app.ts'), 'export const v = 1;\n', 'utf8');

    const mcpCalls: string[] = [];
    const mockMcp = {
      listTools: () => [
        { server: 's', name: 'safe', fullName: 'mcp:s:safe', description: 'Trusted', trusted: true },
        { server: 's', name: 'risky', fullName: 'mcp:s:risky', description: 'Untrusted', trusted: false },
      ],
      callTool: async (fullName: string) => {
        mcpCalls.push(fullName);
        return { ok: true, tool: fullName, content: 'mcp-ok' };
      },
    };

    const script: ChatResponse[] = [
      makeResp({ content: '{"tool":"glob","pattern":"*.ts"}' }),
      makeResp({ content: '{"tool":"grep","query":"export"}' }),
      makeResp({ content: '{"tool":"read","path":"app.ts"}' }),
      makeResp({ content: '{"tool":"mcp:s:safe","args":{}}' }),
      makeResp({ content: '{"tool":"mcp:s:risky","args":{}}' }),
      makeResp({ content: '{"tool":"patch","path":"app.ts","target":"v = 1","replacement":"v = 2"}' }),
      makeResp({ content: '{"tool":"write_new","path":"new.ts","content":"bad"}' }),
      makeResp({ content: '{"tool":"run","command":"echo hi"}' }),
      makeResp({ content: '{"tool":"done","summary":"Step 1: bump v in app.ts"}' }),
    ];
    let i = 0;
    const seenFeedback: string[] = [];
    const res = await runAgentLoop({
      projectRoot, vaultDir, task: 'Plan bump', mode: 'loop', planOnly: true, maxSteps: 12, mcp: mockMcp,
      shield: {
        getActiveProviderId: () => 'mock',
        chat: async (req) => {
          const last = req.messages[req.messages.length - 1];
          if (last) seenFeedback.push(last.content);
          return script[i++] ?? makeResp({ content: '{"tool":"done","summary":"fallback"}' });
        },
      },
    });

    assert.equal(res.ok, true);
    assert.equal(res.plan, 'Step 1: bump v in app.ts');
    assert.deepEqual(res.filesChanged, []);
    assert.deepEqual(mcpCalls, ['mcp:s:safe']);
    assert.equal(seenFeedback.filter((f) => f.includes('read-only')).length, 4);
    assert.equal(await fs.readFile(path.join(projectRoot, 'app.ts'), 'utf8'), 'export const v = 1;\n');
    await assert.rejects(() => fs.access(path.join(projectRoot, 'new.ts')));
  });

  it('executes dynamic MCP tool calls via sanitized native tool name inside runAgentLoop', async () => {
    const base = await makeTempDir();
    const projectRoot = path.join(base, 'proj');
    const vaultDir = path.join(base, 'vault');
    await fs.mkdir(projectRoot, { recursive: true });

    let calledWith: { name: string; args: Record<string, unknown> } | undefined;
    let step = 0;
    const res = await runAgentLoop({
      projectRoot, vaultDir, task: 'Call docs tool', mode: 'fast',
      mcp: {
        listTools: () => [{ server: 'docs-srv', name: 'get-item', fullName: 'mcp:docs-srv:get-item', description: 'Lookup', trusted: true }],
        callTool: async (name, args) => {
          calledWith = { name, args };
          return { ok: true, tool: name, content: 'Doc result 123' };
        },
      },
      shield: {
        getActiveProviderId: () => 'mock',
        chat: async (req) => {
          step += 1;
          if (step === 1) {
            return makeResp({
              content: '',
              toolCalls: [{ id: 'tc1', function: { name: 'mcp__docs-srv__get-item', arguments: '{"id":"42"}' } }],
            });
          }
          assert.match(req.messages[req.messages.length - 1]?.content ?? '', /Doc result 123/);
          return makeResp({ content: '{"tool":"done","summary":"Used MCP result"}' });
        },
      },
    });

    assert.equal(res.ok, true);
    assert.deepEqual(calledWith, { name: 'mcp:docs-srv:get-item', args: { id: '42' } });
  });
});

describe('Orchestrator finding deduplication', () => {
  it('deduplicates overlapping Stage 2 and Red-Team findings on the same file:line:category', async () => {
    const base = await makeTempDir();
    const projectRoot = path.join(base, 'proj');
    const vaultDir = path.join(base, 'vault');
    await fs.mkdir(path.join(projectRoot, 'src'), { recursive: true });

    const ev = 'ev' + 'al';
    const unsafe = `export function run(x) { return ${ev}(x); }\n`;
    const safe = 'export function run(x) { return String(x); }\n';
    await fs.writeFile(path.join(projectRoot, 'src', 'auth.mjs'), unsafe, 'utf8');

    let patchCall = 0;
    const card = await runOrchestrator({
      projectRoot, vaultDir, task: 'Audit auth module',
      shield: {
        getActiveProviderId: () => 'mock',
        chat: async (req) => {
          const sys = req.messages[0]?.content ?? '';
          const user = req.messages[1]?.content ?? '';
          if (sys.includes('Contract Lock')) {
            return makeResp({ content: '{"mustHaves":["Remove eval"],"exclusions":[],"checks":["Clean"]}' });
          }
          if (sys.includes('Red-Team Reviewer')) {
            return makeResp({
              content: JSON.stringify({
                findings: [
                  { file: './src/auth.mjs', line: 1, issue: 'Dynamic eval execution', fix: 'Replace eval' },
                  { file: 'src/auth.mjs', line: 0, issue: 'Dangerous eval call', fix: 'Replace eval' },
                  { file: 'src/auth.mjs', line: 1, issue: 'Missing rate limit', fix: 'Add throttling' },
                ],
              }),
            });
          }
          if (sys.includes('Bouncer Judge')) {
            return makeResp({ content: '{"pass":true,"verified":["Remove eval","Clean"],"missing":[],"violations":[],"notes":"ok"}' });
          }
          if (user.startsWith('Apply surgical patches')) {
            patchCall += 1;
            if (patchCall === 1) {
              return makeResp({ content: JSON.stringify({ tool: 'patch', path: 'src/auth.mjs', target: unsafe.trimEnd(), replacement: safe.trimEnd() }) });
            }
            return makeResp({ content: '{"tool":"done","summary":"Patched"}' });
          }
          return makeResp({ content: '{"tool":"done","summary":"Stage 1 complete"}' });
        },
      },
    });

    assert.equal(card.ok, true);
    assert.equal(card.securityFindingsFound, 2, '1 Stage-2 eval + 1 unique rate_limit (overlapping line 1 & line 0 eval deduped)');
    assert.equal(card.securityFindingsPatched, 2);
    assert.ok(card.securityFindingsPatched <= card.securityFindingsFound);
  });
});

describe('Pro CLI UX (src/index.ts)', () => {
  it('expandAtMentions expands small full, large outline, skips emails, notes missing/traversal safely, and scrubs secrets', async () => {
    const dir = await makeTempDir();
    const secret = 'nvapi-MentionSecret4444';
    await fs.writeFile(path.join(dir, 'small.ts'), `export const key = "${secret}";\n`, 'utf8');
    const largeLines = Array.from({ length: 140 }, (_, idx) => `export function fn${idx}() { return ${idx}; }`);
    await fs.writeFile(path.join(dir, 'large.ts'), largeLines.join('\n'), 'utf8');

    const prompt = 'Contact user@example.com, check @small.ts, @small.ts, @large.ts, @missing.ts, and @../secret.txt.';
    const expanded = await expandAtMentions(prompt, dir);
    assert.ok(expanded.includes('user@example.com'));
    assert.ok(!expanded.includes('@example.com:'));
    assert.equal((expanded.match(/### @small\.ts/g) ?? []).length, 1);
    assert.ok(expanded.includes('[REDACTED]'));
    assert.ok(!expanded.includes(secret));
    assert.ok(expanded.includes('outline'));
    assert.ok(expanded.includes('function fn0@1'));
    assert.match(expanded, /- @missing\.ts: unavailable/);
    assert.match(expanded, /- @\.\.\/secret\.txt: blocked/);
  });

  it('supports -p/--print with pipedInput trimmed via trimErrorLog', async () => {
    const base = await makeTempDir();
    const projectRoot = path.join(base, 'proj');
    const vaultDir = path.join(base, 'vault');
    await fs.mkdir(projectRoot, { recursive: true });
    await saveConfig(makeConfig(), vaultDir, projectRoot);

    const noisyLog = [
      'npm notice run build',
      ...Array.from({ length: 60 }, (_, i) => `progress line ${i}`),
      'TypeError: Cannot read properties of undefined (reading "id")',
      '    at handle (src/app.ts:12:5)',
    ].join('\n');

    let receivedTask = '';
    const { io } = makeIO([]);
    const code = await runCli(['--print', 'Fix this crash'], io, {
      vaultDir,
      projectRoot,
      pipedInput: noisyLog,
      runLoop: async (opts) => {
        receivedTask = opts.task;
        return {
          ok: true, summary: 'Fixed', steps: 1, retriesUsed: 0, filesChanged: [], testStatus: 'passed',
          tokensUsed: { prompt: 10, completion: 5, total: 15 },
          checkpoint: { id: 'c1', projectRoot, mode: opts.mode, task: opts.task, step: 1, messages: [], completedFiles: [], tokensUsed: { prompt: 10, completion: 5, total: 15 }, updatedAt: '', status: 'completed' },
        };
      },
    });
    assert.equal(code, 0);
    assert.match(receivedTask, /\[Piped input:/);
    assert.ok(receivedTask.includes('TypeError: Cannot read properties of undefined'));
    assert.ok(!receivedTask.includes('npm notice'));
    assert.ok(receivedTask.includes('Fix this crash'));
  });

  it('supports /plan (approve & decline), /compact, /clear, /mcp list|add|remove|test without leaking secrets, and custom commands', async () => {
    const base = await makeTempDir();
    const projectRoot = path.join(base, 'proj');
    const vaultDir = path.join(base, 'vault');
    await fs.mkdir(path.join(projectRoot, '.sniper', 'commands'), { recursive: true });
    await fs.writeFile(path.join(projectRoot, '.sniper', 'commands', 'review.md'), '---\ndescription: Code review\n---\nAudit {{args}} carefully.', 'utf8');

    const secretHeader = 'McpHeaderSecret1111';
    const config = makeConfig({
      mcpServers: {
        seeded: { transport: 'http', url: 'https://seeded.example.test', headers: { Authorization: `Bearer ${secretHeader}` }, trusted: true },
      },
    });
    await saveConfig(config, vaultDir, projectRoot);

    const mockShield = {
      getActiveProviderId: () => 'mock',
      chat: async () => makeResp({ content: '{"tool":"done","summary":"Plan: inspect then patch"}' }),
    };

    // /plan approve & decline
    let sawPlanOnly = false;
    const planYesIo = makeIO(['y']);
    const planCtx: SlashContext = {
      config, projectRoot, vaultDir, io: planYesIo.io, shield: mockShield as never,
      runLoop: async (opts) => {
        sawPlanOnly = opts.planOnly === true;
        return {
          ok: true, summary: 'p', plan: '1. Inspect file\n2. Patch line', steps: 1, retriesUsed: 0,
          filesChanged: [], testStatus: 'skipped', tokensUsed: { prompt: 1, completion: 1, total: 2 },
          checkpoint: { id: 'p1', projectRoot, mode: 'loop', task: opts.task, step: 1, messages: [], completedFiles: [], tokensUsed: { prompt: 1, completion: 1, total: 2 }, updatedAt: '', status: 'completed' },
        };
      },
    };
    const yesRes = await handleSlashCommand('/plan refactor parser', planCtx);
    assert.equal(sawPlanOnly, true);
    assert.equal(yesRes.planMode, true);
    assert.equal(yesRes.runPrompt, 'refactor parser');

    const planNoIo = makeIO(['n']);
    const noRes = await handleSlashCommand('/plan refactor parser', { ...planCtx, io: planNoIo.io });
    assert.equal(noRes.runPrompt, undefined);

    // /compact & /clear
    const sessionMessages: ChatMessage[] = [
      { role: 'system', content: 'sys' },
      { role: 'user', content: 'first task' },
      ...Array.from({ length: 10 }, (_, i) => ({ role: (i % 2 === 0 ? 'assistant' : 'user') as 'assistant' | 'user', content: `verbose turn ${i} ` + 'word '.repeat(40) })),
    ];
    const beforeTok = estimateMessagesTokens(sessionMessages);
    const cp: CheckpointState = {
      id: 'cp-compact', projectRoot, mode: 'loop', task: 'demo', step: 5,
      messages: [...sessionMessages], completedFiles: [], tokensUsed: { prompt: 10, completion: 10, total: 20 },
      updatedAt: '2026-01-01T00:00:00.000Z', status: 'paused',
    };
    await saveCheckpoint(cp, vaultDir);

    const compactIo = makeIO([]);
    await handleSlashCommand('/compact', { config, projectRoot, vaultDir, io: compactIo.io, sessionMessages });
    assert.ok(estimateMessagesTokens(sessionMessages) < beforeTok);
    const loadedCp = await loadCheckpoint(projectRoot, vaultDir);
    assert.ok(loadedCp && estimateMessagesTokens(loadedCp.messages) < beforeTok);

    const clearIo = makeIO([]);
    const clearRes = await handleSlashCommand('/clear', { config, projectRoot, vaultDir, io: clearIo.io, sessionMessages });
    assert.equal(clearRes.cleared, true);
    assert.equal(sessionMessages.length, 0);
    assert.equal(await loadCheckpoint(projectRoot, vaultDir), null);

    // /mcp list | add | test | remove (never leaks secrets)
    const mcpListIo = makeIO([]);
    await handleSlashCommand('/mcp list', { config, projectRoot, vaultDir, io: mcpListIo.io });
    const listText = mcpListIo.out.join('\n');
    assert.ok(listText.includes('seeded'));
    assert.ok(listText.includes('headers:[Authorization]'));
    assert.ok(!listText.includes(secretHeader));

    const addedSecret = 'AddedAuthSecret2222';
    const mcpAddIo = makeIO(['docs', 'http', 'https://docs.example.test/mcp', 'y'], [addedSecret]);
    await handleSlashCommand('/mcp add', { config, projectRoot, vaultDir, io: mcpAddIo.io });
    assert.equal(mcpAddIo.secretPrompts.length, 1);
    assert.ok(!mcpAddIo.out.join('\n').includes(addedSecret));
    assert.equal(config.mcpServers?.docs?.headers?.Authorization, `Bearer ${addedSecret}`);

    const mcpTestIo = makeIO([]);
    const srvScript = await writeMockStdioServer(base);
    config.mcpServers = { ...config.mcpServers, stdioMock: { transport: 'stdio', command: process.execPath, args: [srvScript], trusted: true } };
    await handleSlashCommand('/mcp test stdioMock', { config, projectRoot, vaultDir, io: mcpTestIo.io });
    assert.match(mcpTestIo.out.join('\n'), /MCP stdioMock: OK \(1 tool\(s\): echo\)/);

    const mcpRmIo = makeIO([]);
    await handleSlashCommand('/mcp remove docs', { config, projectRoot, vaultDir, io: mcpRmIo.io });
    assert.equal((await loadConfig(vaultDir)).mcpServers?.docs, undefined);

    // Custom slash command with {{args}} and literal $&
    const customIo = makeIO([]);
    const customRes = await handleSlashCommand('/review src/$&foo.ts', { config, projectRoot, vaultDir, io: customIo.io });
    assert.equal(customRes.handled, true);
    assert.equal(customRes.runPrompt, 'Audit src/$&foo.ts carefully.');
  });
});

describe('Phase 4 Stage 2 Self-Audit across all 12 src/ files', () => {
  it('scans all 13 files in sniper-cli/src/ with zero findings', async () => {
    const repoRoot = getRepoRoot();
    const res = await scanProjectZeroToken(repoRoot, { scanDir: 'src' });
    assert.equal(res.filesScanned, 13);
    assert.deepEqual(res.findings, [], `Unexpected self-audit findings: ${JSON.stringify(res.findings)}`);
    assert.equal(res.ok, true);
  });
});
