import { readdir, readFile, stat } from 'node:fs/promises';
import path from 'node:path';
import { executeGuarded, type FirewallAssessment } from './firewall.js';
import { detectStack, runAgentLoop } from './loop.js';
import { verifyMediaOutput, type ExecProbe, type MediaExpectation, type MediaVerification } from './radar.js';
import { extractOutline, trimErrorLog } from './reader.js';
import type { ImmortalShield } from './shield.js';
import type { TokenUsage } from './vault.js';

export interface RequirementChecklist { mustHaves: string[]; exclusions: string[]; checks: string[]; }
export type ScanSeverity = 'high' | 'medium' | 'low';
export type ScanCategory = 'secret' | 'stub' | 'empty_handler' | 'wildcard_cors' | 'eval' | 'raw_sql' | 'build_error';
export interface ScanFinding { file: string; line: number; category: ScanCategory; severity: ScanSeverity; message: string; snippet: string; }
export interface ScanResult { ok: boolean; filesScanned: number; findings: ScanFinding[]; buildStatus: 'passed' | 'failed' | 'skipped'; buildError?: string; }
export interface BouncerVerdict { pass: boolean; verified: string[]; missing: string[]; violations: string[]; notes: string; }
export interface BouncerAuditResult { verdict: BouncerVerdict; roundsUsed: number; filesChanged: string[]; mediaVerified: MediaVerification[]; tokensUsed: TokenUsage; }

const SKIP_DIRS = new Set(['node_modules', 'dist', '.git', '.sniper-undo', 'coverage', '.next', 'build', 'out']);
const SOURCE_EXTS = new Set(['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs', '.py', '.go', '.rs', '.java', '.kt', '.vue', '.svelte']);
const MAX_SCAN_BYTES = 512 * 1024;
const MAX_CHECKLIST_ITEMS = 10;

const TEST_PATH_RE = /(?:^|\/)(?:test|tests|__tests__|spec|specs)\//i;
const TEST_FILE_RE = /(?:\.(?:test|spec)\.[A-Za-z]+|^test_.*\.py|_test\.(?:py|go|rs))$/i;
const SECURITY_FILE_RE =
  /(?:^|[/_.\-])(?:auth|login|signin|session|jwt|oauth|token|rbac|perm[a-z]*|middleware|route[rs]?|api|controller[s]?|handler[s]?|db|database|sql|query|queries|repo(?:sitory|sitories)?|upload[s]?|multipart|webhook[s]?|payment[s]?|stripe|admin|vault|firewall|shield|crypto|password[s]?|passwd)(?:$|[/_.\-0-9])/;

const KEY_PREFIXES = [
  'sk-or-v1-', 'sk-proj-', 'sk-ant-', 'sk_live_', 'pk_live_', 'rk_live_', 'github_pat_',
  'nvapi-', 'glpat-', 'xoxb-', 'xoxp-', 'xoxa-', 'xoxr-', 'sk-', 'gsk_',
  'ghp_', 'gho_', 'ghu_', 'ghs_', 'ghr_', 'AIza', 'AKIA', 'ASIA', 'hf_', 'r8_',
];
const KEY_PREFIX_RE = new RegExp(`(?<![A-Za-z0-9])(?:${KEY_PREFIXES.join('|')})[A-Za-z0-9_-]{6,}`, 'g');
const PEM_KEY_RE = new RegExp(`-----BE${'GIN'} (?:[A-Z0-9]+ )*PRI${'VATE'} KEY-----`);
const STUB_RE = new RegExp(`\\b(?:${['TO' + 'DO', 'FIX' + 'ME', 'PLACE' + 'HOLDER', 'HA' + 'CK', 'XX' + 'X'].join('|')})\\b`, 'i');
const EMPTY_CATCH_RE = /\bcatch\s*(?:\([^)]*\))?\s*\{\s*\}/;
const EMPTY_EVENT_RE = /\bon[A-Z]\w*\s*=\s*\{\s*(?:async\s*)?(?:\([^)]*\)|[A-Za-z_$][\w$]*)\s*=>\s*\{\s*\}\s*\}/;
const EMPTY_ROUTE_RE = /\b(?:app|router|server)\.(?:get|post|put|patch|delete|all|use)\s*\([^;\n]*?(?:=>|\bfunction\s*\([^)]*\))\s*\{\s*\}\s*\)/;
const CORS_RE = /(?:Access-Control-Allow-Origin['"]?\s*[:,]\s*['"]\*['"]|\bcors\s*\(\s*\{[^}]*\borigin\s*:\s*['"]\*['"]|\borigin\s*:\s*['"]\*['"])/i;
const EVAL_CALL_RE = new RegExp(`(?:(?<![.\\w$])ev${'al'}\\s*\\(|\\bnew\\s+Func${'tion'}\\s*\\()`);
const SQL_VERB_RE = /\b(?:SELECT\b[\s\S]*?\bFROM|INSERT\s+INTO|UPDATE\b[\s\S]*?\bSET|DELETE\s+FROM)\b/i;
const TEMPLATE_SQL_RE = /`[^`]*\b(?:SELECT\b[^`]*\bFROM|INSERT\s+INTO|UPDATE\b[^`]*\bSET|DELETE\s+FROM)\b[^`]*\$\{[^}]+\}[^`]*`/i;
const PY_FSQL_RE = /\bf["'][^"']*\b(?:SELECT\b[^"']*\bFROM|INSERT\s+INTO|UPDATE\b[^"']*\bSET|DELETE\s+FROM)\b[^"']*\{[^}]+\}[^"']*["']/i;
const CONCAT_SQL_RE = /["'][^"']*\b(?:SELECT\b[^"']*\bFROM|INSERT\s+INTO|UPDATE\b[^"']*\bSET|DELETE\s+FROM)\b[^"']*["']\s*\+|\+\s*["'][^"']*\b(?:WHERE|VALUES|SET|AND|OR)\b/i;

const isObj = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);
const isStrArr = (v: unknown): v is string[] => Array.isArray(v) && v.every((item) => typeof item === 'string');
const toPosix = (p: string): string => p.split(path.sep).join('/');
const clip = (s: string, max = 160): string => (s.trim().length <= max ? s.trim() : `${s.trim().slice(0, max - 3)}...`);
const addUsage = (a: TokenUsage, b: TokenUsage): TokenUsage => ({ prompt: a.prompt + b.prompt, completion: a.completion + b.completion, total: a.total + b.total });

function parseObj(raw: string): Record<string, unknown> | null {
  try { const v: unknown = JSON.parse(raw); return isObj(v) ? v : null; } catch { return null; }
}

export function parseJsonCandidates(text: string): Record<string, unknown>[] {
  const out: Record<string, unknown>[] = [];
  for (const m of text.matchAll(/```(?:json)?\s*([\s\S]*?)```/gi)) {
    const obj = parseObj((m[1] ?? '').trim());
    if (obj) out.push(obj);
  }
  let depth = 0, start = -1, inStr = false, esc = false;
  for (let i = 0; i < text.length; i += 1) {
    const ch = text[i];
    if (depth === 0) { if (ch === '{') { start = i; depth = 1; inStr = false; esc = false; } continue; }
    if (inStr) { if (esc) esc = false; else if (ch === '\\') esc = true; else if (ch === '"') inStr = false; continue; }
    if (ch === '"') inStr = true;
    else if (ch === '{') depth += 1;
    else if (ch === '}' && --depth === 0 && start >= 0) {
      const obj = parseObj(text.slice(start, i + 1));
      if (obj) out.push(obj);
      start = -1;
    }
  }
  return out;
}

function cleanList(items: unknown): string[] {
  if (!Array.isArray(items)) return [];
  const seen = new Set<string>();
  const out: string[] = [];
  for (const item of items) {
    if (typeof item !== 'string') continue;
    const t = item.trim();
    if (t && !seen.has(t)) { seen.add(t); out.push(t); }
  }
  return out;
}

function capChecklist(list: RequirementChecklist, fallbackTask: string): RequirementChecklist {
  const fallback = fallbackTask.trim().replace(/\s+/g, ' ').slice(0, 140) || 'Complete requested task';
  const must = list.mustHaves.length > 0 ? list.mustHaves : [fallback];
  const out: RequirementChecklist = { mustHaves: [], exclusions: [], checks: [] };
  let total = 0;
  const take = (src: string[], dst: string[], maxCount: number): void => {
    for (const item of src) {
      if (total >= MAX_CHECKLIST_ITEMS || dst.length >= maxCount) break;
      dst.push(item);
      total += 1;
    }
  };
  const reserveExcl = Math.min(2, list.exclusions.length);
  const reserveChecks = Math.min(2, list.checks.length);
  take(must, out.mustHaves, Math.max(1, MAX_CHECKLIST_ITEMS - reserveExcl - reserveChecks));
  take(list.exclusions, out.exclusions, Math.max(reserveExcl, MAX_CHECKLIST_ITEMS - total - reserveChecks));
  take(list.checks, out.checks, MAX_CHECKLIST_ITEMS - total);
  take(must.slice(out.mustHaves.length), out.mustHaves, MAX_CHECKLIST_ITEMS);
  return out;
}

export function parseChecklist(text: string, fallbackTask: string): RequirementChecklist {
  for (const obj of parseJsonCandidates(text)) {
    const mustHaves = cleanList(obj.mustHaves ?? obj.must_haves);
    const exclusions = cleanList(obj.exclusions);
    const checks = cleanList(obj.checks ?? obj.verification);
    if (mustHaves.length + exclusions.length + checks.length > 0) {
      return capChecklist({ mustHaves, exclusions, checks }, fallbackTask);
    }
  }
  const mustHaves: string[] = [], exclusions: string[] = [], checks: string[] = [];
  let section: 'mustHaves' | 'exclusions' | 'checks' = 'mustHaves';
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.trim();
    if (!line) continue;
    const bullet = line.match(/^(?:[-*•]|\d+[.)])\s+(.+)$/);
    if (!bullet) {
      const h = line.replace(/^[#*\s]+|[*:]+$/g, '').trim();
      if (/^must[- ]?haves?/i.test(h)) section = 'mustHaves';
      else if (/^(?:exclusions?|out[- ]of[- ]scope|do not|never)/i.test(h)) section = 'exclusions';
      else if (/^(?:checks?|verif(?:y|ication)|acceptance)/i.test(h)) section = 'checks';
      continue;
    }
    const item = (bullet[1] ?? '').trim();
    if (item) (section === 'exclusions' ? exclusions : section === 'checks' ? checks : mustHaves).push(item);
  }
  return capChecklist({ mustHaves: cleanList(mustHaves), exclusions: cleanList(exclusions), checks: cleanList(checks) }, fallbackTask);
}

export function isSecurityCriticalFile(relPath: string): boolean {
  return SECURITY_FILE_RE.test(toPosix(relPath).replace(/([a-z0-9])([A-Z])/g, '$1_$2').toLowerCase());
}

export async function listSourceFiles(projectRoot: string, opts?: { scanDir?: string; includeTests?: boolean }): Promise<string[]> {
  const rootAbs = path.resolve(projectRoot);
  const startAbs = opts?.scanDir ? path.resolve(rootAbs, opts.scanDir) : rootAbs;
  const relStart = path.relative(rootAbs, startAbs);
  if (relStart === '..' || relStart.startsWith(`..${path.sep}`) || path.isAbsolute(relStart)) {
    throw new Error(`Scan directory escapes project root: ${opts?.scanDir}`);
  }
  try { if (!(await stat(startAbs)).isDirectory()) return []; } catch { return []; }

  const files: string[] = [];
  const walk = async (dir: string): Promise<void> => {
    const entries = await readdir(dir, { withFileTypes: true });
    entries.sort((a, b) => a.name.localeCompare(b.name));
    for (const entry of entries) {
      if (entry.isSymbolicLink()) continue;
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) { if (!SKIP_DIRS.has(entry.name)) await walk(full); continue; }
      if (!entry.isFile() || !SOURCE_EXTS.has(path.extname(entry.name).toLowerCase())) continue;
      const rel = toPosix(path.relative(rootAbs, full));
      if (!opts?.includeTests && (TEST_PATH_RE.test(rel) || TEST_FILE_RE.test(entry.name))) continue;
      files.push(rel);
    }
  };
  await walk(startAbs);
  return files;
}

function splitCodeAndComment(line: string, isPy: boolean): { code: string; comment: string } {
  let quote: "'" | '"' | '`' | null = null;
  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i]!, next = line[i + 1];
    if (quote) { if (ch === '\\') i += 1; else if (ch === quote) quote = null; continue; }
    if (ch === "'" || ch === '"' || ch === '`') { quote = ch; continue; }
    if (isPy && ch === '#') return { code: line.slice(0, i), comment: line.slice(i + 1) };
    if (!isPy && ch === '/' && (next === '/' || next === '*')) return { code: line.slice(0, i), comment: line.slice(i + 2) };
  }
  const trimmed = line.trimStart();
  return !isPy && trimmed.startsWith('*') ? { code: '', comment: trimmed.slice(1) } : { code: line, comment: '' };
}

function maskStrings(code: string): string {
  let out = '', quote: "'" | '"' | '`' | null = null;
  for (let i = 0; i < code.length; i += 1) {
    const ch = code[i]!;
    if (quote) {
      if (ch === '\\') { i += 1; out += '  '; } else if (ch === quote) { quote = null; out += ch; } else out += ' ';
      continue;
    }
    if (ch === "'" || ch === '"' || ch === '`') quote = ch;
    out += ch;
  }
  return out;
}

const isRegexDefLine = (code: string): boolean =>
  /(?:=\s*|[(,]\s*)\/(?!\/)(?:\\.|[^/\n])+\/[gimsuy]*\s*[;,)]?\s*$/.test(code) || /\bnew\s+RegExp\s*\(/.test(code);

function hasExtraSecret(line: string, secret: string): boolean {
  if (secret.length < 6 || secret === '[REDACTED]' || !line.includes(secret)) return false;
  const escaped = secret.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  return !new RegExp(`\\[[^\\]]*${escaped}[^\\]]*\\]`).test(line);
}

export async function scanProjectZeroToken(
  projectRoot: string,
  opts?: { scanDir?: string; runBuild?: boolean; includeTests?: boolean; confirm?: (a: FirewallAssessment) => Promise<boolean>; extraSecrets?: string[] },
): Promise<ScanResult> {
  const files = await listSourceFiles(projectRoot, { scanDir: opts?.scanDir, includeTests: opts?.includeTests });
  const findings: ScanFinding[] = [];
  const extraSecrets = (opts?.extraSecrets ?? []).filter((s) => s.length >= 6 && s !== '[REDACTED]');
  let filesScanned = 0;

  for (const rel of files) {
    const full = path.join(path.resolve(projectRoot), rel);
    let content: string;
    try {
      if ((await stat(full)).size > MAX_SCAN_BYTES) continue;
      content = await readFile(full, 'utf8');
    } catch { continue; }
    filesScanned += 1;
    const isPy = rel.endsWith('.py');
    const lines = content.split(/\r?\n/);

    for (let i = 0; i < lines.length; i += 1) {
      const raw = lines[i]!, { code, comment } = splitCodeAndComment(raw, isPy);
      const regexLine = isRegexDefLine(code), masked = maskStrings(code);
      const add = (category: ScanCategory, severity: ScanSeverity, message: string): void => {
        findings.push({ file: rel, line: i + 1, category, severity, message, snippet: clip(raw) });
      };

      if (PEM_KEY_RE.test(raw)) {
        add('secret', 'high', 'Hardcoded PEM private key detected');
      } else {
        KEY_PREFIX_RE.lastIndex = 0;
        let m: RegExpExecArray | null;
        while ((m = KEY_PREFIX_RE.exec(raw)) !== null) {
          const next = raw[m.index + m[0].length];
          if (next === '|' || next === '[' || (m[0].endsWith('-') && (next === "'" || next === '"'))) continue;
          add('secret', 'high', 'Potential hardcoded API key detected');
          break;
        }
      }
      if (extraSecrets.some((s) => hasExtraSecret(raw, s))) add('secret', 'high', 'Known secret value leaked in source');
      if (comment && STUB_RE.test(comment)) add('stub', 'medium', 'Comment contains unresolved task marker');

      if (!regexLine && !isPy) {
        const multilineEmptyCatch = /\bcatch\s*(?:\([^)]*\))?\s*\{\s*$/.test(code) && (lines[i + 1] ?? '').trim() === '}';
        if (EMPTY_CATCH_RE.test(masked) || multilineEmptyCatch) add('empty_handler', 'low', 'Empty catch block swallows errors silently');
        else if (EMPTY_EVENT_RE.test(masked) || EMPTY_ROUTE_RE.test(masked)) add('empty_handler', 'low', 'Empty event or route handler detected');
        if (CORS_RE.test(code)) add('wildcard_cors', 'medium', 'Wildcard CORS origin (*) detected');
        if (EVAL_CALL_RE.test(masked)) add('eval', 'high', 'Dynamic code execution detected');
      }
      if (!regexLine && (TEMPLATE_SQL_RE.test(code) || (isPy && PY_FSQL_RE.test(code)) || (CONCAT_SQL_RE.test(code) && SQL_VERB_RE.test(code)))) {
        add('raw_sql', 'high', 'SQL query built via string interpolation or concatenation');
      }
    }
  }

  let buildStatus: ScanResult['buildStatus'] = 'skipped', buildError: string | undefined;
  if (opts?.runBuild === true) {
    const stack = await detectStack(projectRoot);
    if (stack.buildCmd) {
      const exec = await executeGuarded(stack.buildCmd, { cwd: projectRoot, confirm: opts.confirm });
      if (exec.blocked || exec.deniedByUser || exec.timedOut || exec.exitCode !== 0) {
        const trimmed = trimErrorLog([exec.stderr, exec.stdout].filter(Boolean).join('\n'));
        buildStatus = 'failed';
        buildError = trimmed.summary;
        findings.push({ file: '.', line: 1, category: 'build_error', severity: 'high', message: `Build failed: ${trimmed.summary}`, snippet: clip(trimmed.snippet) });
      } else buildStatus = 'passed';
    }
  }
  return { ok: findings.length === 0, filesScanned, findings, buildStatus, ...(buildError ? { buildError } : {}) };
}

export function parseBouncerVerdict(text: string): BouncerVerdict | null {
  for (const obj of parseJsonCandidates(text)) {
    if (typeof obj.pass === 'boolean' && isStrArr(obj.verified) && isStrArr(obj.missing) && isStrArr(obj.violations) && typeof obj.notes === 'string') {
      return { pass: obj.pass, verified: cleanList(obj.verified), missing: cleanList(obj.missing), violations: cleanList(obj.violations), notes: obj.notes.trim() };
    }
  }
  return null;
}

async function buildCompactDigest(projectRoot: string): Promise<string> {
  const files = await listSourceFiles(projectRoot, { includeTests: false });
  const lines = [`Project files (${files.length}): ${files.slice(0, 60).join(', ')}${files.length > 60 ? ', ...' : ''}`];
  for (const rel of files.slice(0, 20)) {
    try {
      const outline = await extractOutline(projectRoot, rel);
      const syms = outline.symbols.slice(0, 12).map((s) => `${s.kind}:${s.name}@${s.line}`).join(', ');
      lines.push(`- ${rel} (${outline.totalLines}L)${syms ? ` [${syms}]` : ''}`);
    } catch { lines.push(`- ${rel}`); }
  }
  return lines.join('\n');
}

export async function runBouncerAudit(opts: {
  projectRoot: string; task: string; checklist: RequirementChecklist;
  shield: Pick<ImmortalShield, 'chat' | 'getActiveProviderId'>; maxRounds?: number;
  mediaPaths?: string[]; mediaExpected?: MediaExpectation;
  confirm?: (a: FirewallAssessment) => Promise<boolean>; vaultDir?: string;
  onEvent?: (msg: string) => void; onDiff?: (diff: string) => void; color?: boolean; probe?: ExecProbe;
}): Promise<BouncerAuditResult> {
  const maxRounds = Math.max(0, opts.maxRounds ?? 2);
  let roundsUsed = 0, tokensUsed: TokenUsage = { prompt: 0, completion: 0, total: 0 };
  const filesChanged = new Set<string>();

  while (true) {
    const digest = await buildCompactDigest(opts.projectRoot);
    const mediaVerified: MediaVerification[] = [], mediaFailures: string[] = [];
    for (const mp of opts.mediaPaths ?? []) {
      const mv = await verifyMediaOutput(mp, opts.mediaExpected, { probe: opts.probe });
      mediaVerified.push(mv);
      if (!mv.ok) mediaFailures.push(`Media check failed for ${mp}: ${mv.errors.join('; ')}`);
    }
    const prompt = [
      `Task: ${opts.task}`,
      `Checklist JSON: ${JSON.stringify(opts.checklist)}`,
      mediaVerified.length > 0 ? `Media verification: ${JSON.stringify(mediaVerified)}` : '',
      digest,
      'Verify every mustHave and check, and flag any exclusion violation. Reply with strict JSON only:',
      '{"pass":boolean,"verified":["..."],"missing":["..."],"violations":["..."],"notes":"..."}',
    ].filter(Boolean).join('\n\n');

    opts.onEvent?.(`[Stage 4] Bouncer audit round ${roundsUsed + 1}/${maxRounds + 1}`);
    const res = await opts.shield.chat({
      messages: [
        { role: 'system', content: 'You are sniper-cli Bouncer Judge. Be strict, honest, and return JSON only.' },
        { role: 'user', content: prompt },
      ],
    });
    tokensUsed = addUsage(tokensUsed, res.usage);

    const parsed = parseBouncerVerdict(res.content);
    const verdict: BouncerVerdict = parsed ?? { pass: false, verified: [], missing: ['Judge returned invalid verdict JSON'], violations: [], notes: clip(res.content, 240) };
    for (const err of mediaFailures) { if (!verdict.missing.includes(err)) verdict.missing.push(err); verdict.pass = false; }

    if (verdict.pass && verdict.missing.length === 0 && verdict.violations.length === 0) {
      return { verdict, roundsUsed, filesChanged: [...filesChanged], mediaVerified, tokensUsed };
    }
    if (!parsed || roundsUsed >= maxRounds) {
      verdict.pass = false;
      return { verdict, roundsUsed, filesChanged: [...filesChanged], mediaVerified, tokensUsed };
    }

    roundsUsed += 1;
    opts.onEvent?.(`[Stage 4] Bouncer rejected; surgical fix ${roundsUsed}/${maxRounds}`);
    const fixTask = [
      `Fix these exact Bouncer findings for task: ${opts.task}`,
      verdict.missing.length > 0 ? `Missing requirements to implement:\n- ${verdict.missing.join('\n- ')}` : '',
      verdict.violations.length > 0 ? `Violations to remove/strip:\n- ${verdict.violations.join('\n- ')}` : '',
      verdict.notes ? `Judge notes: ${verdict.notes}` : '',
      'Make minimal surgical edits and verify.',
    ].filter(Boolean).join('\n\n');

    const fixRes = await runAgentLoop({
      projectRoot: opts.projectRoot, task: fixTask, mode: 'loop', shield: opts.shield,
      maxRetries: 2, maxSteps: 8, confirm: opts.confirm, vaultDir: opts.vaultDir,
      onEvent: opts.onEvent, onDiff: opts.onDiff, color: opts.color,
    });
    for (const f of fixRes.filesChanged) filesChanged.add(f);
    tokensUsed = addUsage(tokensUsed, fixRes.tokensUsed);
  }
}
