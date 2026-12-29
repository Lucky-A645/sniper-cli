import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { after, describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';
import {
  isSecurityCriticalFile,
  parseBouncerVerdict,
  parseChecklist,
  runBouncerAudit,
  scanProjectZeroToken,
  type RequirementChecklist,
} from '../src/bouncer.js';
import { formatScorecard, runOrchestrator } from '../src/orchestrator.js';
import type { ExecProbe } from '../src/radar.js';
import type { ChatRequest, ChatResponse } from '../src/shield.js';
import { loadCheckpoint, type CheckpointState } from '../src/vault.js';

const tempDirs: string[] = [];

async function makeTempDir(prefix = 'sniper-qa-p3-'): Promise<string> {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

function makeResp(partial: Partial<ChatResponse> & Pick<ChatResponse, 'content'>): ChatResponse {
  return {
    providerId: 'mock-primary',
    model: 'mock-model',
    usage: { prompt: 20, completion: 10, total: 30 },
    fallbackCount: 0,
    ...partial,
  };
}

function getRepoRoot(): string {
  // Works from both test/ and compiled dist/test/.
  const here = path.dirname(fileURLToPath(import.meta.url));
  const candidate = path.resolve(here, '..');
  return path.basename(candidate) === 'dist' ? path.resolve(candidate, '..') : candidate;
}

after(async () => {
  await Promise.all(
    tempDirs.splice(0).map((dir) => fs.rm(dir, { recursive: true, force: true })),
  );
});

describe('parseChecklist', () => {
  it('caps JSON checklists >10 items while reserving slots for exclusions and checks', () => {
    const raw = JSON.stringify({
      mustHaves: Array.from({ length: 10 }, (_, i) => `Requirement ${i + 1}`),
      exclusions: ['No telemetry', 'No cloud account', 'No third exclusion'],
      checks: ['npm test passes', 'No stubs remain', 'No third check'],
    });

    const parsed = parseChecklist(`\`\`\`json\n${raw}\n\`\`\``, 'fallback task');
    const total = parsed.mustHaves.length + parsed.exclusions.length + parsed.checks.length;
    assert.equal(total, 10);
    assert.deepEqual(parsed.exclusions, ['No telemetry', 'No cloud account']);
    assert.deepEqual(parsed.checks, ['npm test passes', 'No stubs remain']);
    assert.equal(parsed.mustHaves.length, 6);
    assert.equal(parsed.mustHaves[0], 'Requirement 1');
    assert.equal(parsed.mustHaves[5], 'Requirement 6');
  });

  it('parses bullet sections with snake_case aliases and deduplicates items', () => {
    const md = [
      '### Must-Haves',
      '- Add login endpoint',
      '- Add login endpoint',
      '2. Hash passwords with scrypt',
      '### Exclusions',
      '- Never store plaintext passwords',
      '### Acceptance',
      '- Run unit tests',
    ].join('\n');

    const parsed = parseChecklist(md, 'fallback');
    assert.deepEqual(parsed.mustHaves, ['Add login endpoint', 'Hash passwords with scrypt']);
    assert.deepEqual(parsed.exclusions, ['Never store plaintext passwords']);
    assert.deepEqual(parsed.checks, ['Run unit tests']);

    const snake = parseChecklist(
      '{"must_haves":["Item A"],"exclusions":["No B"],"verification":["Check C"]}',
      'fallback',
    );
    assert.deepEqual(snake, {
      mustHaves: ['Item A'],
      exclusions: ['No B'],
      checks: ['Check C'],
    });
  });

  it('falls back cleanly when model output is malformed or empty', () => {
    assert.deepEqual(parseChecklist('Not JSON and no bullets here', 'Build auth service'), {
      mustHaves: ['Build auth service'],
      exclusions: [],
      checks: [],
    });
    assert.deepEqual(parseChecklist('{broken json', '   '), {
      mustHaves: ['Complete requested task'],
      exclusions: [],
      checks: [],
    });
  });
});

describe('isSecurityCriticalFile', () => {
  it('matches auth, routes, api, db, sql, upload, vault, firewall, and crypto paths', () => {
    for (const file of [
      'src/auth.ts',
      'src/userAuth.ts',
      'src/routes/users.ts',
      'src/api/orders.ts',
      'lib/db.ts',
      'db/schema.sql.ts',
      'src/handlers/upload.ts',
      'src/vault.ts',
      'src/firewall.ts',
      'src/crypto/sign.ts',
    ]) {
      assert.equal(isSecurityCriticalFile(file), true, `Expected critical: ${file}`);
    }
  });

  it('does not flag ordinary utility, theme, or documentation files', () => {
    for (const file of ['src/utils.ts', 'src/theme.ts', 'src/theme.css', 'README.md', 'src/format.ts']) {
      assert.equal(isSecurityCriticalFile(file), false, `Expected non-critical: ${file}`);
    }
  });
});

describe('scanProjectZeroToken', () => {
  it('detects secrets, stubs, empty handlers, wildcard CORS, eval/Function, and raw SQL without false-flagging .eval()', async () => {
    const dir = await makeTempDir();
    await fs.mkdir(path.join(dir, 'src'), { recursive: true });

    const skFake = ['sk', 'proj', 'FakeSecretValue12345'].join('-');
    const nvFake = ['nvapi', 'FakeNvidiaKey987654'].join('-');
    const customSecret = 'CustomLeakedTokenXYZ99';
    const stubTodo = 'TO' + 'DO';
    const stubFix = 'FIX' + 'ME';
    const stubHolder = 'PLACE' + 'HOLDER';
    const ev = 'ev' + 'al';
    const fnCtor = 'new ' + 'Func' + 'tion';

    await fs.writeFile(
      path.join(dir, 'src', 'bad.ts'),
      [
        `export const openai = "${skFake}";`,
        `export const nvidia = "${nvFake}";`,
        `export const leaked = "${customSecret}";`,
        `// ${stubTodo}: wire real logic`,
        `/* ${stubFix}: handle edge case */`,
        `// ${stubHolder}`,
        'try { work(); } catch (err) {}',
        'app.get("/health", (req, res) => {});',
        'export const headers = { "Access-Control-Allow-Origin": "*" };',
        `export function runDyn(code: string) { return ${ev}(code); }`,
        `export function mkFn(body: string) { return ${fnCtor}("x", body); }`,
        'export function okDotEval(model: { eval: (s: string) => number }) { return model.eval("x"); }',
        'export const q1 = "SELECT * FROM users WHERE id = " + userId;',
        'export const q2 = `DELETE FROM sessions WHERE id = ${sid}`;',
      ].join('\n'),
      'utf8',
    );
    await fs.writeFile(
      path.join(dir, 'src', 'queries.py'),
      'def get_user(uid):\n    return f"SELECT * FROM users WHERE id = {uid}"\n',
      'utf8',
    );

    const res = await scanProjectZeroToken(dir, { extraSecrets: [customSecret] });
    assert.equal(res.ok, false);
    assert.equal(res.filesScanned, 2);
    assert.equal(res.buildStatus, 'skipped');

    const byCat = (cat: string) => res.findings.filter((f) => f.category === cat);
    assert.equal(byCat('secret').length, 3);
    assert.equal(byCat('stub').length, 3);
    assert.equal(byCat('empty_handler').length, 2);
    assert.equal(byCat('wildcard_cors').length, 1);
    assert.equal(byCat('eval').length, 2, 'must flag eval() and new Function() but NOT .eval()');
    assert.equal(byCat('raw_sql').length, 3, 'must flag concat, template literal, and Python f-string SQL');
    assert.ok(!res.findings.some((f) => f.snippet.includes('model.eval(')));
  });

  it('flags build_error when runBuild is true on a failing temp project', async () => {
    const dir = await makeTempDir();
    await fs.writeFile(path.join(dir, 'fail-build.mjs'), 'console.error("tsc fail"); process.exit(1);\n', 'utf8');
    await fs.writeFile(
      path.join(dir, 'package.json'),
      JSON.stringify({ name: 'broken-build', scripts: { build: 'node fail-build.mjs' } }),
      'utf8',
    );
    await fs.writeFile(path.join(dir, 'index.js'), 'export const x = 1;\n', 'utf8');

    const res = await scanProjectZeroToken(dir, { runBuild: true });
    assert.equal(res.ok, false);
    assert.equal(res.buildStatus, 'failed');
    assert.ok(res.buildError);
    assert.ok(res.findings.some((f) => f.category === 'build_error'));
  });

  it('returns ok: true with zero findings on a clean temp project', async () => {
    const dir = await makeTempDir();
    await fs.writeFile(path.join(dir, 'math.ts'), 'export const add = (a: number, b: number): number => a + b;\n', 'utf8');
    const res = await scanProjectZeroToken(dir);
    assert.equal(res.ok, true);
    assert.equal(res.filesScanned, 1);
    assert.deepEqual(res.findings, []);
  });

  it('passes real self-audit on sniper-cli/src/ (all 13 source files)', async () => {
    const repoRoot = getRepoRoot();
    const res = await scanProjectZeroToken(repoRoot, { scanDir: 'src' });
    assert.equal(res.filesScanned, 13);
    assert.deepEqual(res.findings, [], `Unexpected self-audit findings: ${JSON.stringify(res.findings)}`);
    assert.equal(res.ok, true);
  });
});

describe('parseBouncerVerdict', () => {
  it('parses fenced JSON and bare balanced JSON with escaped quotes', () => {
    const fenced = parseBouncerVerdict(
      'Review:\n```json\n{"pass":true,"verified":["login"],"missing":[],"violations":[],"notes":"looks solid"}\n```',
    );
    assert.deepEqual(fenced, {
      pass: true,
      verified: ['login'],
      missing: [],
      violations: [],
      notes: 'looks solid',
    });

    const bare = parseBouncerVerdict(
      'Verdict is {"pass":false,"verified":[],"missing":["rate limit"],"violations":["used \\"eval\\""],"notes":"found \\"{\\"bad\\"}\\" pattern"} done.',
    );
    assert.deepEqual(bare, {
      pass: false,
      verified: [],
      missing: ['rate limit'],
      violations: ['used "eval"'],
      notes: 'found "{"bad"}" pattern',
    });
  });

  it('returns null on malformed or incomplete verdict JSON', () => {
    assert.equal(parseBouncerVerdict('no json'), null);
    assert.equal(parseBouncerVerdict('{"pass":"yes","verified":[],"missing":[],"violations":[],"notes":""}'), null);
    assert.equal(parseBouncerVerdict('{"pass":true,"verified":[]}'), null);
    assert.equal(parseBouncerVerdict('{"pass":true'), null);
  });
});

describe('runBouncerAudit', () => {
  const checklist: RequirementChecklist = {
    mustHaves: ['Export greet() returning greeting'],
    exclusions: ['No debug logs'],
    checks: ['Returns Hello'],
  };

  it('passes on round 0 when verdict passes with zero missing or violations', async () => {
    const dir = await makeTempDir();
    await fs.writeFile(path.join(dir, 'greet.mjs'), 'export const greet = () => "Hello";\n', 'utf8');

    const res = await runBouncerAudit({
      projectRoot: dir,
      task: 'Add greet helper',
      checklist,
      shield: {
        getActiveProviderId: () => 'mock-judge',
        chat: async () =>
          makeResp({
            content: JSON.stringify({
              pass: true,
              verified: ['Export greet() returning greeting', 'Returns Hello'],
              missing: [],
              violations: [],
              notes: 'All checks satisfied.',
            }),
          }),
      },
    });

    assert.equal(res.verdict.pass, true);
    assert.equal(res.roundsUsed, 0);
    assert.deepEqual(res.filesChanged, []);
    assert.equal(res.tokensUsed.total, 30);
  });

  it('triggers targeted fix loop on missing feature + exclusion violation and passes on round 1', async () => {
    const base = await makeTempDir();
    const projectRoot = path.join(base, 'proj');
    const vaultDir = path.join(base, 'vault');
    await fs.mkdir(projectRoot, { recursive: true });
    await fs.writeFile(
      path.join(projectRoot, 'greet.mjs'),
      'export const greet = () => { console.log("debug"); return "Hi"; };\n',
      'utf8',
    );

    let judgeCalls = 0;
    let fixCalls = 0;
    const seenFixTasks: string[] = [];

    const res = await runBouncerAudit({
      projectRoot,
      vaultDir,
      task: 'Add greet helper without debug logs',
      checklist,
      maxRounds: 2,
      shield: {
        getActiveProviderId: () => 'mock',
        chat: async (req: ChatRequest) => {
          const sys = req.messages[0]?.content ?? '';
          if (sys.includes('Bouncer Judge')) {
            judgeCalls += 1;
            if (judgeCalls === 1) {
              return makeResp({
                content: JSON.stringify({
                  pass: false,
                  verified: [],
                  missing: ['Returns Hello'],
                  violations: ['No debug logs'],
                  notes: 'Remove console.log and return Hello',
                }),
              });
            }
            return makeResp({
              content: JSON.stringify({
                pass: true,
                verified: ['Export greet() returning greeting', 'Returns Hello'],
                missing: [],
                violations: [],
                notes: 'Fixed cleanly.',
              }),
            });
          }
          fixCalls += 1;
          if (fixCalls === 1) {
            seenFixTasks.push(req.messages[1]?.content ?? '');
            return makeResp({
              content: JSON.stringify({
                tool: 'patch',
                path: 'greet.mjs',
                target: 'export const greet = () => { console.log("debug"); return "Hi"; };',
                replacement: 'export const greet = () => "Hello";',
              }),
            });
          }
          return makeResp({ content: '{"tool":"done","summary":"Removed debug log and returned Hello"}' });
        },
      },
    });

    assert.equal(judgeCalls, 2);
    assert.equal(res.roundsUsed, 1);
    assert.equal(res.verdict.pass, true);
    assert.deepEqual(res.filesChanged, ['greet.mjs']);
    assert.match(seenFixTasks[0] ?? '', /Returns Hello/);
    assert.match(seenFixTasks[0] ?? '', /No debug logs/);
    assert.equal(await fs.readFile(path.join(projectRoot, 'greet.mjs'), 'utf8'), 'export const greet = () => "Hello";\n');
  });

  it('stops cleanly at strict maxRounds: 2 when judge keeps rejecting', async () => {
    const base = await makeTempDir();
    const projectRoot = path.join(base, 'proj');
    const vaultDir = path.join(base, 'vault');
    await fs.mkdir(projectRoot, { recursive: true });
    await fs.writeFile(path.join(projectRoot, 'app.mjs'), 'export const x = 1;\n', 'utf8');

    let judgeCalls = 0;
    const res = await runBouncerAudit({
      projectRoot,
      vaultDir,
      task: 'Impossible spec',
      checklist,
      maxRounds: 2,
      shield: {
        getActiveProviderId: () => 'mock',
        chat: async (req) => {
          if ((req.messages[0]?.content ?? '').includes('Bouncer Judge')) {
            judgeCalls += 1;
            return makeResp({
              content: JSON.stringify({
                pass: false,
                verified: [],
                missing: ['Still missing'],
                violations: [],
                notes: 'Try again',
              }),
            });
          }
          return makeResp({ content: '{"tool":"done","summary":"no change"}' });
        },
      },
    });

    assert.equal(judgeCalls, 3);
    assert.equal(res.roundsUsed, 2);
    assert.equal(res.verdict.pass, false);
    assert.deepEqual(res.verdict.missing, ['Still missing']);
  });

  it('forces verdict.pass = false when media probe fails even if LLM judge passes', async () => {
    const dir = await makeTempDir();
    const videoPath = path.join(dir, 'clip.mp4');
    await fs.writeFile(videoPath, 'fake-media-bytes', 'utf8');

    const failingProbe: ExecProbe = async () => ({
      exitCode: 1,
      stdout: '',
      stderr: 'Invalid data found when processing input',
    });

    const res = await runBouncerAudit({
      projectRoot: dir,
      task: 'Render 1080p clip',
      checklist,
      maxRounds: 0,
      mediaPaths: [videoPath],
      mediaExpected: { width: 1920, height: 1080, minDurationSec: 5 },
      probe: failingProbe,
      shield: {
        getActiveProviderId: () => 'mock',
        chat: async () =>
          makeResp({
            content: JSON.stringify({
              pass: true,
              verified: ['Export greet() returning greeting', 'Returns Hello'],
              missing: [],
              violations: [],
              notes: 'Judge thought it passed.',
            }),
          }),
      },
    });

    assert.equal(res.verdict.pass, false);
    assert.equal(res.mediaVerified.length, 1);
    assert.equal(res.mediaVerified[0]?.ok, false);
    assert.ok(res.verdict.missing.some((m) => m.includes('Media check failed')));
  });
});

describe('runOrchestrator (5-stage E2E)', () => {
  it('runs all 5 stages, patches security findings in src/auth.ts, updates checkpoint, and formats honest scorecard', async () => {
    const base = await makeTempDir();
    const projectRoot = path.join(base, 'proj');
    const vaultDir = path.join(base, 'vault');
    await fs.mkdir(path.join(projectRoot, 'src'), { recursive: true });
    await fs.writeFile(
      path.join(projectRoot, 'package.json'),
      JSON.stringify({ name: 'auth-demo', type: 'module', scripts: { test: 'node test.mjs' } }),
      'utf8',
    );
    await fs.writeFile(
      path.join(projectRoot, 'test.mjs'),
      "import assert from 'node:assert/strict';\nimport { corsHeaders, findUser, legacy } from './src/auth.mjs';\nassert.equal(findUser('alice').params[0], 'alice');\nassert.ok(corsHeaders['Access-Control-Allow-Origin']);\nassert.equal(typeof legacy, 'function');\n",
      'utf8',
    );

    const cp: CheckpointState = {
      id: 'cp-orch-1',
      projectRoot,
      mode: 'orchestrator',
      task: 'Build secure auth helper',
      step: 0,
      messages: [],
      completedFiles: [],
      tokensUsed: { prompt: 0, completion: 0, total: 0 },
      updatedAt: '2026-01-01T00:00:00.000Z',
      status: 'running',
    };

    const ev = 'ev' + 'al';
    const unsafeAuth = [
      'export const corsHeaders = { "Access-Control-Allow-Origin": "*" };',
      'export function findUser(id) {',
      '  return { sql: `SELECT * FROM users WHERE id = ${id}`, params: [id] };',
      '}',
      `export function legacy(x) { return ${ev}(x); }`,
      '',
    ].join('\n');
    const safeAuth = [
      'export const corsHeaders = { "Access-Control-Allow-Origin": "https://app.example" };',
      'export function findUser(id) {',
      '  return { sql: "SELECT * FROM users WHERE id = ?", params: [id] };',
      '}',
      'export function legacy(x) { return String(x); }',
      '',
    ].join('\n');

    let stage1Call = 0;
    let stage3PatchCall = 0;
    let sawRedTeam = false;
    const events: string[] = [];

    const card = await runOrchestrator({
      projectRoot,
      vaultDir,
      task: 'Build auth module with parameterized query and strict CORS',
      checkpoint: cp,
      color: false,
      onEvent: (msg) => events.push(msg),
      shield: {
        getActiveProviderId: () => 'primary-orch',
        chat: async (req) => {
          const sys = req.messages[0]?.content ?? '';
          const user = req.messages[1]?.content ?? '';

          if (sys.includes('Contract Lock')) {
            return makeResp({
              providerId: 'primary-orch',
              fallbackCount: 1,
              usage: { prompt: 40, completion: 20, total: 60 },
              content: JSON.stringify({
                mustHaves: ['Export findUser()', 'Use strict CORS header'],
                exclusions: ['No raw SQL'],
                checks: ['npm test passes'],
              }),
            });
          }
          if (sys.includes('Red-Team Reviewer')) {
            sawRedTeam = true;
            assert.match(user, /src\/auth\.mjs/);
            return makeResp({
              providerId: 'primary-orch',
              fallbackCount: 1,
              usage: { prompt: 50, completion: 30, total: 80 },
              content: JSON.stringify({
                findings: [
                  { file: 'src/auth.mjs', issue: 'Dynamic eval execution', fix: 'Remove eval call' },
                ],
              }),
            });
          }
          if (sys.includes('Bouncer Judge')) {
            return makeResp({
              providerId: 'primary-orch',
              usage: { prompt: 30, completion: 15, total: 45 },
              content: JSON.stringify({
                pass: true,
                verified: ['Export findUser()', 'Use strict CORS header', 'npm test passes'],
                missing: [],
                violations: [],
                notes: 'Clean and verified.',
              }),
            });
          }
          if (user.startsWith('Apply surgical patches')) {
            stage3PatchCall += 1;
            if (stage3PatchCall === 1) {
              return makeResp({
                usage: { prompt: 30, completion: 20, total: 50 },
                content: JSON.stringify({
                  tool: 'patch',
                  path: 'src/auth.mjs',
                  target: unsafeAuth.trimEnd(),
                  replacement: safeAuth.trimEnd(),
                }),
              });
            }
            return makeResp({
              usage: { prompt: 10, completion: 5, total: 15 },
              content: '{"tool":"done","summary":"Patched auth security issues"}',
            });
          }
          stage1Call += 1;
          if (stage1Call === 1) {
            return makeResp({
              usage: { prompt: 25, completion: 25, total: 50 },
              content: JSON.stringify({
                tool: 'write_new',
                path: 'src/auth.mjs',
                content: unsafeAuth,
              }),
            });
          }
          return makeResp({
            usage: { prompt: 10, completion: 5, total: 15 },
            content: '{"tool":"done","summary":"Created initial auth module"}',
          });
        },
      },
    });

    assert.equal(sawRedTeam, true);
    assert.equal(card.ok, true);
    assert.equal(card.requirementsVerified, 3);
    assert.equal(card.requirementsTotal, 3);
    assert.equal(card.securityFindingsFound, 3, '3 Stage-2 findings (CORS, SQL, eval); overlapping Red-Team eval deduped');
    assert.equal(card.securityFindingsPatched, 3);
    assert.equal(card.remainingScanFindings.length, 0);
    assert.equal(card.buildTestStatus, 'passed');
    assert.equal(card.activeProvider, 'primary-orch');
    assert.equal(card.fallbackCount, 2);
    assert.equal(card.bouncerRoundsUsed, 0);
    assert.equal(card.tokensUsed.total, 60 + 65 + 80 + 65 + 45);
    assert.ok(card.filesChanged.includes('src/auth.mjs'));

    const text = formatScorecard(card);
    for (const label of [
      'PASS',
      'Requirements Verified: 3/3',
      'Security Findings Patched: 3/3 (remaining: 0)',
      'Build/Test Status: passed',
      'Provider: primary-orch (fallbacks: 2)',
      'Tokens: 315',
      'Bouncer Rounds: 0',
    ]) {
      assert.ok(text.includes(label), `Missing label in scorecard: ${label}`);
    }

    const patchedContent = await fs.readFile(path.join(projectRoot, 'src', 'auth.mjs'), 'utf8');
    assert.ok(!patchedContent.includes('SELECT * FROM users WHERE id = ${'));
    assert.ok(!patchedContent.includes('"*"'));
    assert.ok(!patchedContent.includes(`${ev}(`));

    assert.ok(events.some((e) => e.includes('[Stage 0]')));
    assert.ok(events.some((e) => e.includes('[Stage 1]')));
    assert.ok(events.some((e) => e.includes('[Stage 2]')));
    assert.ok(events.some((e) => e.includes('[Stage 3]')));
    assert.ok(events.some((e) => e.includes('[Stage 4]')));

    const saved = await loadCheckpoint(projectRoot, vaultDir);
    assert.ok(saved);
    assert.equal(saved.status, 'completed');
    assert.equal(saved.tokensUsed.total, 315);
  });

  it('skips Red-Team LLM call on clean projects without security-critical files and saves failed checkpoint on rejection', async () => {
    const base = await makeTempDir();
    const projectRoot = path.join(base, 'proj');
    const vaultDir = path.join(base, 'vault');
    await fs.mkdir(path.join(projectRoot, 'src'), { recursive: true });
    await fs.writeFile(path.join(projectRoot, 'src', 'math.mjs'), 'export const sum = (a, b) => a + b;\n', 'utf8');

    let redTeamCalled = false;
    const events: string[] = [];
    const cp: CheckpointState = {
      id: 'cp-clean-fail',
      projectRoot,
      mode: 'orchestrator',
      task: 'Clean math task',
      step: 0,
      messages: [],
      completedFiles: [],
      tokensUsed: { prompt: 0, completion: 0, total: 0 },
      updatedAt: '2026-01-01T00:00:00.000Z',
      status: 'running',
    };

    const card = await runOrchestrator({
      projectRoot,
      vaultDir,
      task: 'Keep sum helper clean',
      maxBouncerRounds: 0,
      checkpoint: cp,
      onEvent: (m) => events.push(m),
      shield: {
        getActiveProviderId: () => 'mock-clean',
        chat: async (req) => {
          const sys = req.messages[0]?.content ?? '';
          if (sys.includes('Contract Lock')) {
            return makeResp({ content: '{"mustHaves":["Keep sum"],"exclusions":[],"checks":["Clean"]}' });
          }
          if (sys.includes('Red-Team Reviewer')) {
            redTeamCalled = true;
            return makeResp({ content: '{"findings":[]}' });
          }
          if (sys.includes('Bouncer Judge')) {
            return makeResp({
              content: '{"pass":false,"verified":[],"missing":["Missing docs"],"violations":[],"notes":"Need docs"}',
            });
          }
          return makeResp({ content: '{"tool":"done","summary":"Checked math"}' });
        },
      },
    });

    assert.equal(redTeamCalled, false);
    assert.ok(events.some((e) => /Skipped Red-Team pass/.test(e)));
    assert.equal(card.ok, false);
    assert.equal(card.securityFindingsFound, 0);
    assert.equal(card.securityFindingsPatched, 0);
    assert.equal(card.bouncerRoundsUsed, 0);

    const saved = await loadCheckpoint(projectRoot, vaultDir);
    assert.ok(saved);
    assert.equal(saved.status, 'failed');
  });
});
