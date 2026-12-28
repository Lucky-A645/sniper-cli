import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { after, describe, it } from 'node:test';
import {
  ImmortalShield,
  compressMessages,
  estimateMessagesTokens,
  parseRetryAfterMs,
  type ShieldEvent,
} from '../src/shield.js';
import {
  assertNotInsideProject,
  clearCheckpoint,
  collectVaultSecrets,
  fetchModels,
  getCheckpointPath,
  getConfigPath,
  getVaultDir,
  loadCheckpoint,
  loadConfig,
  loadEnvSecrets,
  normalizeBaseUrl,
  saveCheckpoint,
  saveConfig,
  scrubMessages,
  scrubSecrets,
  type ChatMessage,
  type CheckpointState,
  type ProviderConfig,
  type SniperConfig,
} from '../src/vault.js';

const tempDirs: string[] = [];

async function makeTempDir(prefix = 'sniper-qa-vault-'): Promise<string> {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

function makeProvider(overrides: Partial<ProviderConfig> = {}): ProviderConfig {
  return {
    id: 'primary',
    name: 'Primary Provider',
    baseUrl: 'https://primary.example.test/v1',
    apiKey: 'nvapi-PrimaryTestKey123456',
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

function makeCheckpoint(projectRoot: string, overrides: Partial<CheckpointState> = {}): CheckpointState {
  return {
    id: 'cp-001',
    projectRoot,
    mode: 'loop',
    task: 'Refactor auth middleware safely',
    step: 2,
    messages: [{ role: 'user', content: 'Refactor auth middleware' }],
    completedFiles: ['src/auth.ts'],
    tokensUsed: { prompt: 100, completion: 40, total: 140 },
    updatedAt: '2026-01-01T00:00:00.000Z',
    status: 'running',
    ...overrides,
  };
}

function jsonResponse(body: unknown, status = 200, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json', ...headers },
  });
}

function textResponse(body: string, status: number, headers: Record<string, string> = {}): Response {
  return new Response(body, { status, headers });
}

after(async () => {
  await Promise.all(
    tempDirs.splice(0).map((dir) => fs.rm(dir, { recursive: true, force: true })),
  );
});

describe('vault permissions and isolation', () => {
  it('saves config with 0o700 dir and 0o600 file permissions and tightens permissive files on load', async () => {
    const base = await makeTempDir();
    const vaultDir = path.join(base, 'isolated-vault');
    const projectDir = path.join(base, 'my-project');
    await fs.mkdir(projectDir, { recursive: true });

    const cfg = makeConfig({
      providers: [makeProvider({ baseUrl: 'https://primary.example.test/v1///' })],
    });
    const configPath = await saveConfig(cfg, vaultDir, projectDir);
    assert.equal(configPath, getConfigPath(vaultDir));

    if (process.platform !== 'win32') {
      const dirStat = await fs.stat(vaultDir);
      const fileStat = await fs.stat(configPath);
      assert.equal(dirStat.mode & 0o777, 0o700);
      assert.equal(fileStat.mode & 0o777, 0o600);

      await fs.chmod(configPath, 0o644);
      assert.equal((await fs.stat(configPath)).mode & 0o777, 0o644);
    }

    const loaded = await loadConfig(vaultDir);
    assert.equal(loaded.providers.length, 1);
    assert.equal(loaded.providers[0]?.baseUrl, 'https://primary.example.test/v1');

    if (process.platform !== 'win32') {
      const tightened = await fs.stat(configPath);
      assert.equal(tightened.mode & 0o777, 0o600);
    }
  });

  it('blocks saving vault data inside projectRoot while allowing sibling prefix directories', async () => {
    const base = await makeTempDir();
    const projectDir = path.join(base, 'proj');
    const insideVault = path.join(projectDir, '.sniper-vault');
    const siblingVault = path.join(base, 'proj-vault');
    await fs.mkdir(projectDir, { recursive: true });

    assert.throws(() => assertNotInsideProject(projectDir, projectDir), /inside project directory/i);
    assert.throws(() => assertNotInsideProject(insideVault, projectDir), /inside project directory/i);
    assert.doesNotThrow(() => assertNotInsideProject(siblingVault, projectDir));

    await assert.rejects(
      () => saveConfig(makeConfig(), insideVault, projectDir),
      /inside project directory/i,
    );

    const saved = await saveConfig(makeConfig(), siblingVault, projectDir);
    assert.equal(saved, path.join(siblingVault, 'config.json'));
  });

  it('returns default config when missing, rejects corrupt JSON, and honors vault dir overrides', async () => {
    const base = await makeTempDir();
    const emptyVault = path.join(base, 'missing-vault');
    const defaults = await loadConfig(emptyVault);
    assert.equal(defaults.version, 1);
    assert.equal(defaults.mode, 'auto');
    assert.deepEqual(defaults.providers, []);

    const corruptVault = path.join(base, 'corrupt-vault');
    await fs.mkdir(corruptVault, { recursive: true });
    await fs.writeFile(path.join(corruptVault, 'config.json'), '{not-valid-json', 'utf8');
    await assert.rejects(() => loadConfig(corruptVault), /Corrupt config file/i);

    assert.equal(getVaultDir(emptyVault), path.resolve(emptyVault));
    const prevEnv = process.env.SNIPER_HOME;
    try {
      process.env.SNIPER_HOME = path.join(base, 'env-vault');
      assert.equal(getVaultDir(), path.resolve(process.env.SNIPER_HOME));
    } finally {
      if (prevEnv === undefined) delete process.env.SNIPER_HOME;
      else process.env.SNIPER_HOME = prevEnv;
    }
  });
});

describe('normalizeBaseUrl', () => {
  it('trims whitespace and strips trailing slashes', () => {
    assert.equal(normalizeBaseUrl('  https://api.example.com/v1///  '), 'https://api.example.com/v1');
    assert.equal(normalizeBaseUrl('http://localhost:11434/v1/'), 'http://localhost:11434/v1');
  });

  it('rejects empty, malformed, and non-http(s) URLs', () => {
    assert.throws(() => normalizeBaseUrl(''), /empty/i);
    assert.throws(() => normalizeBaseUrl('   '), /empty/i);
    assert.throws(() => normalizeBaseUrl('not-a-valid-url'), /valid http or https/i);
    assert.throws(() => normalizeBaseUrl('ftp://example.com/v1'), /protocol/i);
    assert.throws(() => normalizeBaseUrl('file:///etc/passwd'), /protocol/i);
    assert.throws(() => normalizeBaseUrl('javascript:alert(1)'), /protocol/i);
  });
});

describe('fetchModels', () => {
  it('parses OpenAI and Ollama payloads, deduplicates, sorts, and manages Authorization header', async () => {
    const capturedHeaders: Array<Record<string, string>> = [];

    const openAiFetch: typeof fetch = async (input, init) => {
      assert.equal(String(input), 'https://open.example.test/v1/models');
      capturedHeaders.push({ ...(init?.headers as Record<string, string>) });
      return jsonResponse({
        data: [
          { id: 'zeta-model' },
          { id: 'alpha-model' },
          { id: 'zeta-model' },
          { id: '  beta-model  ' },
        ],
      });
    };

    const openAiModels = await fetchModels(
      { baseUrl: 'https://open.example.test/v1/', apiKey: 'sk-FetchKeySecret9876' },
      openAiFetch,
    );
    assert.deepEqual(openAiModels, ['alpha-model', 'beta-model', 'zeta-model']);
    assert.equal(capturedHeaders[0]?.Authorization, 'Bearer sk-FetchKeySecret9876');

    const ollamaFetch: typeof fetch = async (input, init) => {
      assert.equal(String(input), 'http://localhost:11434/v1/models');
      capturedHeaders.push({ ...(init?.headers as Record<string, string>) });
      return jsonResponse({
        models: [
          { name: 'qwen2.5-coder:7b' },
          { name: 'codellama:13b' },
          { name: 'qwen2.5-coder:7b' },
        ],
      });
    };

    const ollamaModels = await fetchModels(
      { baseUrl: 'http://localhost:11434/v1', apiKey: '' },
      ollamaFetch,
    );
    assert.deepEqual(ollamaModels, ['codellama:13b', 'qwen2.5-coder:7b']);
    assert.equal(capturedHeaders[1]?.Authorization, undefined);
  });

  it('scrubs API key on HTTP errors and rejected fetch errors', async () => {
    const secret = 'nvapi-SuperSecretModelKey555';

    await assert.rejects(
      () =>
        fetchModels(
          { baseUrl: 'https://fail.example.test/v1', apiKey: secret },
          async () => textResponse(`Unauthorized key=${secret}`, 401),
        ),
      (err: unknown) => {
        assert.ok(err instanceof Error);
        assert.match(err.message, /HTTP 401/);
        assert.ok(!err.message.includes(secret), 'raw API key leaked in HTTP error');
        assert.ok(err.message.includes('[REDACTED]'));
        return true;
      },
    );

    await assert.rejects(
      () =>
        fetchModels(
          { baseUrl: 'https://fail.example.test/v1', apiKey: secret },
          async () => {
            throw new Error(`network fail with Bearer ${secret}`);
          },
        ),
      (err: unknown) => {
        assert.ok(err instanceof Error);
        assert.ok(!err.message.includes(secret), 'raw API key leaked in network error');
        assert.ok(err.message.includes('[REDACTED]'));
        return true;
      },
    );
  });
});

describe('checkpoints', () => {
  it('saves outside project with 0o600 mode, loads, clears, and rejects corrupt JSON', async () => {
    const base = await makeTempDir();
    const projectDir = path.join(base, 'repo');
    const vaultDir = path.join(base, 'vault');
    await fs.mkdir(projectDir, { recursive: true });

    assert.equal(await loadCheckpoint(projectDir, vaultDir), null);

    const cp = makeCheckpoint(projectDir);
    const cpPath = await saveCheckpoint(cp, vaultDir);
    assert.equal(cpPath, getCheckpointPath(projectDir, vaultDir));
    assert.notEqual(path.dirname(cpPath), projectDir);

    if (process.platform !== 'win32') {
      assert.equal((await fs.stat(path.dirname(cpPath))).mode & 0o777, 0o700);
      assert.equal((await fs.stat(cpPath)).mode & 0o777, 0o600);
      await fs.chmod(cpPath, 0o644);
    }

    const loaded = await loadCheckpoint(projectDir, vaultDir);
    assert.deepEqual(loaded, cp);
    if (process.platform !== 'win32') {
      assert.equal((await fs.stat(cpPath)).mode & 0o777, 0o600);
    }

    await clearCheckpoint(projectDir, vaultDir);
    assert.equal(await loadCheckpoint(projectDir, vaultDir), null);
    await clearCheckpoint(projectDir, vaultDir); // idempotent

    // Reject saving checkpoint inside projectRoot.
    await assert.rejects(
      () => saveCheckpoint(cp, path.join(projectDir, 'nested-vault')),
      /inside project directory/i,
    );

    // Corrupt JSON throws descriptive error.
    await saveCheckpoint(cp, vaultDir);
    await fs.writeFile(cpPath, '[{broken', 'utf8');
    await assert.rejects(() => loadCheckpoint(projectDir, vaultDir), /Corrupt checkpoint file/i);
  });
});

describe('secret scrubber', () => {
  it('loads .env and .env.local secrets accurately while skipping benign values and extracting URL credentials', async () => {
    const projectDir = await makeTempDir();
    await fs.writeFile(
      path.join(projectDir, '.env'),
      [
        '# comment line',
        'export API_TOKEN="double_quoted_secret_123" # trailing comment',
        "SINGLE_KEY='single_quoted_secret_456'",
        'INLINE_VAL=bare_secret_789 # inline comment',
        'PORT=3000',
        'SHORT=abc',
        'DEBUG=true',
        'NODE_ENV=development',
        'HOST=localhost',
        'DATABASE_URL=postgres://dbadmin:p%40ssword123@db.internal:5432/app',
      ].join('\n'),
      'utf8',
    );
    await fs.writeFile(
      path.join(projectDir, '.env.local'),
      'LOCAL_OVERRIDE=local_secret_value_xyz\n',
      'utf8',
    );

    const secrets = await loadEnvSecrets(projectDir);
    assert.ok(secrets.includes('double_quoted_secret_123'));
    assert.ok(secrets.includes('single_quoted_secret_456'));
    assert.ok(secrets.includes('bare_secret_789'));
    assert.ok(secrets.includes('local_secret_value_xyz'));
    assert.ok(secrets.includes('dbadmin:p%40ssword123'));
    assert.ok(secrets.includes('p%40ssword123'));
    assert.ok(secrets.includes('p@ssword123'));
    assert.ok(!secrets.includes('3000'));
    assert.ok(!secrets.includes('abc'));
    assert.ok(!secrets.includes('true'));
    assert.ok(!secrets.includes('development'));
    assert.ok(!secrets.includes('localhost'));

    const vaultSecrets = collectVaultSecrets(
      makeConfig({
        providers: [
          makeProvider({ apiKey: 'nvapi-VaultKeyAlpha111' }),
          makeProvider({ id: 'b', apiKey: '   ', priority: 2 }),
        ],
      }),
    );
    assert.deepEqual(vaultSecrets, ['nvapi-VaultKeyAlpha111']);
  });

  it('scrubs exact secrets, Bearer, known prefixes, PEM blocks, URL auth, and KV pairs while preserving benign token counts', () => {
    const pem = [
      '-----BEGIN RSA PRIVATE KEY-----',
      'MIIEowIBAAKCAQEAtestkeydata',
      '-----END RSA PRIVATE KEY-----',
    ].join('\n');

    const input = [
      'exact=mySuperCustomSecretVal',
      'Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.abcdef.123456',
      'nvapi-AbCdEf1234567890',
      'sk-1234567890abcdef',
      'gsk_AbCdEf1234567890',
      'ghp_AbCdEf1234567890',
      'AIzaSyFakeKey123456789',
      pem,
      'postgres://admin:secretPass@localhost:5432/prod',
      'api_key: "inlineKvSecretValue"',
      "password='anotherSecretPassword'",
      'access_token=bareTokenSecret99',
      'max_tokens: 4096',
      'prompt_tokens: 1234',
      'already=[REDACTED]',
      'enabled_token=false',
    ].join('\n');

    const scrubbed = scrubSecrets(input, ['mySuperCustomSecretVal']);

    for (const forbidden of [
      'mySuperCustomSecretVal',
      'eyJhbGciOiJIUzI1NiJ9',
      'nvapi-AbCdEf1234567890',
      'sk-1234567890abcdef',
      'gsk_AbCdEf1234567890',
      'ghp_AbCdEf1234567890',
      'AIzaSyFakeKey123456789',
      'MIIEowIBAAKCAQEAtestkeydata',
      'admin:secretPass',
      'inlineKvSecretValue',
      'anotherSecretPassword',
      'bareTokenSecret99',
    ]) {
      assert.ok(!scrubbed.includes(forbidden), `expected secret to be redacted: ${forbidden}`);
    }

    assert.ok(scrubbed.includes('Authorization: Bearer [REDACTED]'));
    assert.ok(scrubbed.includes('postgres://[REDACTED]@localhost:5432/prod'));
    assert.ok(scrubbed.includes('api_key: "[REDACTED]"'));
    assert.ok(scrubbed.includes("password='[REDACTED]'"));
    assert.ok(scrubbed.includes('access_token=[REDACTED]'));
    assert.ok(scrubbed.includes('max_tokens: 4096'));
    assert.ok(scrubbed.includes('prompt_tokens: 1234'));
    assert.ok(scrubbed.includes('already=[REDACTED]'));
    assert.ok(scrubbed.includes('enabled_token=false'));
  });

  it('scrubMessages scrubs content and JSON tool_calls arguments without mutating input objects', () => {
    const rawToolArgs = JSON.stringify({
      url: 'https://user:pass@api.example.test',
      api_key: 'customRawSecretXYZ',
      max_tokens: 512,
    });
    const messages: ChatMessage[] = [
      {
        role: 'assistant',
        name: 'bot_sk-NameSecret12345',
        content: 'Using key nvapi-ContentSecret12345',
        tool_calls: [
          {
            id: 'call_1',
            type: 'function',
            function: {
              name: 'http_request',
              arguments: rawToolArgs,
            },
          },
        ],
      },
    ];

    const scrubbed = scrubMessages(messages, ['customRawSecretXYZ']);
    assert.equal(scrubbed.length, 1);

    // Caller objects must remain untouched.
    assert.equal(messages[0]?.content, 'Using key nvapi-ContentSecret12345');
    const origCall = messages[0]?.tool_calls?.[0] as { function: { arguments: string } };
    assert.equal(origCall.function.arguments, rawToolArgs);

    // Scrubbed output is clean and keeps valid JSON in arguments.
    assert.ok(!scrubbed[0]?.content.includes('nvapi-ContentSecret12345'));
    assert.ok(scrubbed[0]?.content.includes('[REDACTED]'));
    assert.equal(scrubbed[0]?.name, 'bot_[REDACTED]');

    const scrubbedCall = scrubbed[0]?.tool_calls?.[0] as { function: { arguments: string } };
    const parsedArgs = JSON.parse(scrubbedCall.function.arguments) as Record<string, unknown>;
    assert.equal(parsedArgs.url, 'https://[REDACTED]@api.example.test');
    assert.equal(parsedArgs.api_key, '[REDACTED]');
    assert.equal(parsedArgs.max_tokens, 512);
  });
});

describe('Token Diet (compressMessages)', () => {
  it('leaves short conversations untouched', () => {
    const msgs: ChatMessage[] = [
      { role: 'system', content: 'You are sniper-cli.' },
      { role: 'user', content: 'Fix bug in login.' },
      { role: 'assistant', content: 'Looking at login.ts.' },
    ];
    const res = compressMessages(msgs, 6000, 6);
    assert.equal(res.compressedCount, 0);
    assert.deepEqual(res.messages, msgs);
    assert.equal(res.estimatedTokens, estimateMessagesTokens(msgs));
  });

  it('compresses stale middle turns while preserving system, first user, and recent turns', () => {
    const msgs: ChatMessage[] = [
      { role: 'system', content: 'SYSTEM_CORE_RULE' },
      { role: 'user', content: 'FIRST_USER_GOAL' },
    ];
    for (let i = 0; i < 12; i += 1) {
      msgs.push({
        role: i % 2 === 0 ? 'assistant' : 'user',
        content: `stale turn ${i} ` + 'x'.repeat(250),
      });
    }
    msgs.push({ role: 'user', content: 'RECENT_USER_MESSAGE' });
    msgs.push({ role: 'assistant', content: 'RECENT_ASSISTANT_MESSAGE' });

    const res = compressMessages(msgs, 400, 2);
    assert.equal(res.compressedCount, 12);

    assert.ok(res.messages.some((m) => m.role === 'system' && m.content === 'SYSTEM_CORE_RULE'));
    assert.ok(res.messages.some((m) => m.role === 'user' && m.content === 'FIRST_USER_GOAL'));
    assert.ok(res.messages.some((m) => m.role === 'user' && m.content === 'RECENT_USER_MESSAGE'));
    assert.ok(res.messages.some((m) => m.role === 'assistant' && m.content === 'RECENT_ASSISTANT_MESSAGE'));

    const dietMsgs = res.messages.filter((m) => m.role === 'system' && m.content.startsWith('[Token Diet:'));
    assert.equal(dietMsgs.length, 1);
    assert.match(dietMsgs[0]!.content, /12 earlier turns compressed/);
  });

  it('folds repeated [Token Diet: summaries without stacking and preserves latest user/assistant', () => {
    const firstBatch: ChatMessage[] = [
      { role: 'system', content: 'SYS' },
      { role: 'user', content: 'INITIAL_TASK' },
      { role: 'assistant', content: 'old a1 ' + 'a'.repeat(400) },
      { role: 'user', content: 'old u1 ' + 'b'.repeat(400) },
      { role: 'assistant', content: 'old a2 ' + 'c'.repeat(400) },
      { role: 'user', content: 'old u2 ' + 'd'.repeat(400) },
      { role: 'user', content: 'LATEST_USER_1' },
      { role: 'assistant', content: 'LATEST_ASSISTANT_1' },
    ];
    const pass1 = compressMessages(firstBatch, 180, 2);
    assert.equal(pass1.compressedCount, 4);

    const secondBatch: ChatMessage[] = [
      ...pass1.messages,
      { role: 'user', content: 'mid u3 ' + 'e'.repeat(400) },
      { role: 'assistant', content: 'mid a3 ' + 'f'.repeat(400) },
      { role: 'user', content: 'FINAL_USER_BIG ' + 'z'.repeat(600) },
      { role: 'assistant', content: 'FINAL_ASSISTANT_BIG ' + 'w'.repeat(600) },
    ];
    const pass2 = compressMessages(secondBatch, 120, 2);
    const dietMsgs = pass2.messages.filter((m) => m.role === 'system' && m.content.startsWith('[Token Diet:'));
    assert.equal(dietMsgs.length, 1, 'Token Diet summaries must fold instead of stacking');
    assert.equal(pass2.compressedCount, 8);
    assert.match(dietMsgs[0]!.content, /8 earlier turns compressed/);

    // Latest user and latest assistant must never be dropped or truncated.
    assert.ok(pass2.messages.some((m) => m.role === 'user' && m.content.startsWith('FINAL_USER_BIG ')));
    assert.ok(pass2.messages.some((m) => m.role === 'assistant' && m.content.startsWith('FINAL_ASSISTANT_BIG ')));
  });
});

describe('parseRetryAfterMs', () => {
  it('parses integer seconds, float seconds, HTTP dates, clamps max to 300_000, and rejects invalid/past', () => {
    const now = Date.UTC(2026, 0, 1, 12, 0, 0);
    assert.equal(parseRetryAfterMs('5', now), 5000);
    assert.equal(parseRetryAfterMs('0', now), 0);
    assert.equal(parseRetryAfterMs('1.5', now), 1500);
    assert.equal(parseRetryAfterMs('999', now), 300_000);

    const futureDate = new Date(now + 12_000).toUTCString();
    assert.equal(parseRetryAfterMs(futureDate, now), 12_000);

    const farFutureDate = new Date(now + 900_000).toUTCString();
    assert.equal(parseRetryAfterMs(farFutureDate, now), 300_000);

    const pastDate = new Date(now - 5_000).toUTCString();
    assert.equal(parseRetryAfterMs(pastDate, now), null);
    assert.equal(parseRetryAfterMs('not-a-date', now), null);
    assert.equal(parseRetryAfterMs('-5', now), null);
    assert.equal(parseRetryAfterMs('', now), null);
    assert.equal(parseRetryAfterMs(null, now), null);
    assert.equal(parseRetryAfterMs(undefined, now), null);
  });
});

describe('ImmortalShield', () => {
  it('silently relays across 429 (with Retry-After), 503, and network failure while scrubbing outbound body', async () => {
    const secretA = 'nvapi-SecretKeyProviderA1111';
    const secretB = 'gsk_SecretKeyProviderB2222';
    const secretC = 'sk-SecretKeyProviderC3333';
    const secretD = 'ghp_SecretKeyProviderD4444';
    const events: ShieldEvent[] = [];
    const seenUrls: string[] = [];
    const seenBodies: string[] = [];

    const providers: ProviderConfig[] = [
      makeProvider({ id: 'p1', baseUrl: 'https://p1.test/v1', apiKey: secretA, priority: 1 }),
      makeProvider({ id: 'p2', baseUrl: 'https://p2.test/v1', apiKey: secretB, priority: 2 }),
      makeProvider({ id: 'p3', baseUrl: 'https://p3.test/v1', apiKey: secretC, priority: 3 }),
      makeProvider({ id: 'p4', baseUrl: 'https://p4.test/v1', apiKey: secretD, priority: 4 }),
    ];

    const shield = new ImmortalShield({
      providers,
      nowImpl: () => 1_000_000,
      sleepImpl: async () => {
        throw new Error('should not sleep while healthy backup exists');
      },
      onEvent: (e) => events.push(e),
      fetchImpl: async (input, init) => {
        const url = String(input);
        seenUrls.push(url);
        seenBodies.push(String(init?.body ?? ''));

        if (url.startsWith('https://p1.test')) {
          return textResponse(`rate limited ${secretA}`, 429, { 'Retry-After': '7' });
        }
        if (url.startsWith('https://p2.test')) {
          return textResponse('upstream unavailable', 503);
        }
        if (url.startsWith('https://p3.test')) {
          throw new Error(`socket reset while sending ${secretC}`);
        }
        return jsonResponse({
          choices: [{ message: { content: 'backup succeeded' } }],
          usage: { prompt_tokens: 10, completion_tokens: 5, total_tokens: 15 },
        });
      },
    });

    const res = await shield.chat({
      messages: [
        { role: 'user', content: `Debug ${secretA} and ${secretB} and ${secretC} and ${secretD}` },
      ],
    });

    assert.equal(res.providerId, 'p4');
    assert.equal(res.content, 'backup succeeded');
    assert.equal(res.fallbackCount, 3);
    assert.deepEqual(res.usage, { prompt: 10, completion: 5, total: 15 });
    assert.equal(shield.getActiveProviderId(), 'p4');
    assert.deepEqual(seenUrls, [
      'https://p1.test/v1/chat/completions',
      'https://p2.test/v1/chat/completions',
      'https://p3.test/v1/chat/completions',
      'https://p4.test/v1/chat/completions',
    ]);

    for (const rawBody of seenBodies) {
      assert.ok(rawBody.includes('[REDACTED]'));
      for (const secret of [secretA, secretB, secretC, secretD]) {
        assert.ok(!rawBody.includes(secret), `outbound body leaked secret ${secret}`);
      }
    }

    const p1Fallback = events.find((e) => e.type === 'fallback' && e.fromProviderId === 'p1');
    assert.ok(p1Fallback && p1Fallback.type === 'fallback');
    assert.equal(p1Fallback.status, 429);
    assert.equal(p1Fallback.retryAfterMs, 7000);
    assert.equal(p1Fallback.toProviderId, 'p2');
    assert.ok(!p1Fallback.reason.includes(secretA));
  });

  it('persists paused checkpoint during cooldown countdown, auto-resumes, and restores status to running', async () => {
    const base = await makeTempDir();
    const projectDir = path.join(base, 'proj');
    const vaultDir = path.join(base, 'vault');
    await fs.mkdir(projectDir, { recursive: true });

    let now = 500_000;
    let callCount = 0;
    const sleeps: number[] = [];
    const statusDuringSleep: string[] = [];
    const events: ShieldEvent[] = [];

    const shield = new ImmortalShield({
      providers: [
        makeProvider({ id: 'p1', baseUrl: 'https://p1.test/v1', priority: 1 }),
        makeProvider({ id: 'p2', baseUrl: 'https://p2.test/v1', priority: 2 }),
      ],
      nowImpl: () => now,
      sleepImpl: async (ms) => {
        const saved = await loadCheckpoint(projectDir, vaultDir);
        assert.ok(saved, 'checkpoint must be saved before sleeping');
        statusDuringSleep.push(saved.status);
        sleeps.push(ms);
        now += ms;
      },
      onEvent: (e) => events.push(e),
      fetchImpl: async () => {
        callCount += 1;
        if (callCount === 1) return textResponse('limit', 429, { 'Retry-After': '2' });
        if (callCount === 2) return textResponse('limit', 429, { 'Retry-After': '4' });
        return jsonResponse({
          choices: [{ message: { content: 'resumed cleanly' } }],
          usage: { prompt_tokens: 12, completion_tokens: 4, total_tokens: 16 },
        });
      },
    });

    const cp = makeCheckpoint(projectDir);
    const res = await shield.chat({
      messages: [{ role: 'user', content: 'continue task' }],
      checkpoint: cp,
      vaultDir,
    });

    assert.equal(res.content, 'resumed cleanly');
    assert.equal(res.providerId, 'p1');
    assert.deepEqual(sleeps, [1000, 1000]);
    assert.deepEqual(statusDuringSleep, ['paused', 'paused']);

    const cooldownEvents = events.filter((e) => e.type === 'cooldown');
    assert.equal(cooldownEvents.length, 2);
    assert.equal(
      cooldownEvents[0]?.type === 'cooldown' ? cooldownEvents[0].message : '',
      'APIs cooling down — auto-resuming in 2s, progress safe',
    );
    assert.equal(
      cooldownEvents[1]?.type === 'cooldown' ? cooldownEvents[1].message : '',
      'APIs cooling down — auto-resuming in 1s, progress safe',
    );

    const finalCp = await loadCheckpoint(projectDir, vaultDir);
    assert.ok(finalCp);
    assert.equal(finalCp.status, 'running');
    assert.equal(finalCp.activeProviderId, 'p1');
    assert.equal(finalCp.tokensUsed.total, 156);
  });

  it('fails fast without sleeping when all providers return 401/403/404', async () => {
    const sleepCalls: number[] = [];
    const secret = 'nvapi-AuthFailKey77777';
    const providers = [
      makeProvider({ id: 'p1', baseUrl: 'https://p1.test/v1', apiKey: secret, priority: 1 }),
      makeProvider({ id: 'p2', baseUrl: 'https://p2.test/v1', apiKey: 'sk-OtherKey88888', priority: 2 }),
      makeProvider({ id: 'p3', baseUrl: 'https://p3.test/v1', apiKey: 'gsk_ThirdKey99999', priority: 3 }),
    ];

    const shield = new ImmortalShield({
      providers,
      sleepImpl: async (ms) => {
        sleepCalls.push(ms);
      },
      fetchImpl: async (input) => {
        const url = String(input);
        if (url.startsWith('https://p1.test')) return textResponse(`bad key ${secret}`, 401);
        if (url.startsWith('https://p2.test')) return textResponse('forbidden', 403);
        return textResponse('model not found', 404);
      },
    });

    await assert.rejects(
      () => shield.chat({ messages: [{ role: 'user', content: 'hello' }] }),
      (err: unknown) => {
        assert.ok(err instanceof Error);
        assert.match(err.message, /non-retryable auth\/model errors/i);
        assert.ok(!err.message.includes(secret), 'raw key leaked in auth failure error');
        return true;
      },
    );

    assert.equal(sleepCalls.length, 0, 'must not sleep through cooldown cycles on 401/403/404');
  });

  it('safely scrubs secrets containing quotes and newlines inside tools without breaking JSON', async () => {
    const secretWithQuote = 'nvapi-QuoteSecret12345';
    const secretAfterNewline = 'sk-NewlineSecret67890';
    let sentRaw = '';

    const shield = new ImmortalShield({
      providers: [makeProvider({ apiKey: secretWithQuote })],
      extraSecrets: [secretAfterNewline],
      fetchImpl: async (_input, init) => {
        sentRaw = String(init?.body ?? '');
        return jsonResponse({
          choices: [{ message: { content: 'ok' } }],
        });
      },
    });

    await shield.chat({
      messages: [{ role: 'user', content: 'run tool' }],
      tools: [
        {
          type: 'function',
          function: {
            name: 'deploy',
            description: `Token "${secretWithQuote}"\nBackup: ${secretAfterNewline}`,
            parameters: {
              type: 'object',
              properties: {
                header: { type: 'string', default: `Bearer ${secretAfterNewline}\n"end"` },
              },
            },
          },
        },
      ],
    });

    assert.ok(!sentRaw.includes(secretWithQuote));
    assert.ok(!sentRaw.includes(secretAfterNewline));

    const parsed = JSON.parse(sentRaw) as {
      tools: Array<{ function: { description: string; parameters: { properties: { header: { default: string } } } } }>;
    };
    assert.equal(parsed.tools[0]?.function.description, 'Token "[REDACTED]"\nBackup: [REDACTED]');
    assert.equal(parsed.tools[0]?.function.parameters.properties.header.default, 'Bearer [REDACTED]\n"end"');
  });

  it('pingProvider returns ok: true on 200 and scrubs keys on HTTP/network failure', async () => {
    let clock = 100;
    const provider = makeProvider({ apiKey: 'nvapi-PingSecretKey123' });

    const okShield = new ImmortalShield({
      providers: [provider],
      nowImpl: () => (clock += 25),
      fetchImpl: async () => jsonResponse({ choices: [{ message: { content: 'pong' } }] }),
    });
    const okRes = await okShield.pingProvider(provider);
    assert.equal(okRes.ok, true);
    assert.equal(okRes.model, provider.model);
    assert.equal(okRes.latencyMs, 25);
    assert.equal(okRes.error, undefined);

    const failHttpShield = new ImmortalShield({
      providers: [provider],
      nowImpl: () => (clock += 10),
      fetchImpl: async () => textResponse(`Invalid ${provider.apiKey}`, 401),
    });
    const failHttpRes = await failHttpShield.pingProvider(provider);
    assert.equal(failHttpRes.ok, false);
    assert.match(failHttpRes.error ?? '', /HTTP 401/);
    assert.ok(!failHttpRes.error?.includes(provider.apiKey));
    assert.ok(failHttpRes.error?.includes('[REDACTED]'));

    const failNetShield = new ImmortalShield({
      providers: [provider],
      nowImpl: () => (clock += 10),
      fetchImpl: async () => {
        throw new Error(`ECONNREFUSED for ${provider.apiKey}`);
      },
    });
    const failNetRes = await failNetShield.pingProvider(provider);
    assert.equal(failNetRes.ok, false);
    assert.ok(!failNetRes.error?.includes(provider.apiKey));
    assert.ok(failNetRes.error?.includes('[REDACTED]'));
  });
});
