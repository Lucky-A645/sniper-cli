import {
  isSecurityCriticalFile,
  listSourceFiles,
  parseChecklist,
  parseJsonCandidates,
  runBouncerAudit,
  scanProjectZeroToken,
  type RequirementChecklist,
  type ScanFinding,
} from './bouncer.js';
import type { FirewallAssessment } from './firewall.js';
import { runAgentLoop } from './loop.js';
import type { McpManager } from './mcp.js';
import type { ExecProbe, MediaExpectation } from './radar.js';
import { smartRead } from './reader.js';
import type { ImmortalShield } from './shield.js';
import type { ToolEventKind } from './ui.js';
import { saveCheckpoint, type CheckpointState, type EffortLevel, type TokenUsage } from './vault.js';

export interface OrchestratorOptions {
  projectRoot: string;
  task: string;
  shield: Pick<ImmortalShield, 'chat' | 'getActiveProviderId'>;
  maxRetries?: number;
  maxBouncerRounds?: number;
  maxSteps?: number;
  mediaPaths?: string[];
  mediaExpected?: MediaExpectation;
  confirm?: (a: FirewallAssessment) => Promise<boolean>;
  checkpoint?: CheckpointState;
  vaultDir?: string;
  onEvent?: (msg: string) => void;
  onToolEvent?: (kind: ToolEventKind, title: string, detail?: string, ok?: boolean) => void;
  onDiff?: (diff: string) => void;
  color?: boolean;
  probe?: ExecProbe;
  runBuildInScan?: boolean;
  mcp?: Pick<McpManager, 'listTools' | 'callTool'>;
  projectMemory?: string;
  extraSecrets?: string[];
  effort?: EffortLevel;
  signal?: AbortSignal;
  onToken?: (chunk: string) => void;
  onThinking?: (chunk: string) => void;
}

export interface OrchestratorScorecard {
  ok: boolean;
  checklist: RequirementChecklist;
  requirementsVerified: number;
  requirementsTotal: number;
  securityFindingsFound: number;
  securityFindingsPatched: number;
  remainingScanFindings: ScanFinding[];
  buildTestStatus: 'passed' | 'failed' | 'skipped';
  activeProvider: string;
  fallbackCount: number;
  tokensUsed: TokenUsage;
  bouncerRoundsUsed: number;
  mediaOk?: boolean;
  filesChanged: string[];
  summary: string;
}

interface RedTeamFinding { file: string; line: number; issue: string; fix: string; }

const normPath = (p: string): string => p.replace(/\\/g, '/').replace(/^\.\//, '');

function inferFindingCategory(text: string): string {
  const s = text.toLowerCase();
  if (/\b(?:sqli?|injection|query)\b/.test(s)) return 'raw_sql';
  if (/\b(?:secret|api[_ -]?key|exposed key|private key|credential|hardcoded|token)\b/.test(s)) return 'secret';
  if (/\b(?:cors|wildcard origin)\b/.test(s)) return 'wildcard_cors';
  if (/\b(?:eval|new function|code exec)/.test(s)) return 'eval';
  if (/\b(?:stub|place\s*holder|unfinished)\b/.test(s)) return 'stub';
  if (/\b(?:empty catch|empty handler|swallow)/.test(s)) return 'empty_handler';
  if (/\b(?:xss|cross[- ]site)\b/.test(s)) return 'xss';
  if (/\b(?:auth|rbac|bypass|privilege|permission)\b/.test(s)) return 'auth';
  if (/\b(?:rate[- ]?limit|brute[- ]?force|throttle)\b/.test(s)) return 'rate_limit';
  return 'other';
}

const scanFindingKey = (f: ScanFinding): string => `${normPath(f.file)}:${f.line}:${f.category}`;

const addUsage = (a: TokenUsage, b: TokenUsage): TokenUsage => ({ prompt: a.prompt + b.prompt, completion: a.completion + b.completion, total: a.total + b.total });
const diffUsage = (after: TokenUsage, before: TokenUsage): TokenUsage => ({
  prompt: Math.max(0, after.prompt - before.prompt), completion: Math.max(0, after.completion - before.completion), total: Math.max(0, after.total - before.total),
});

function formatChecklistPrompt(list: RequirementChecklist): string {
  const parts: string[] = [];
  if (list.mustHaves.length > 0) parts.push(`Must-Haves:\n- ${list.mustHaves.join('\n- ')}`);
  if (list.exclusions.length > 0) parts.push(`Exclusions (DO NOT do):\n- ${list.exclusions.join('\n- ')}`);
  if (list.checks.length > 0) parts.push(`Checks:\n- ${list.checks.join('\n- ')}`);
  return parts.join('\n');
}

function parseRedTeamFindings(text: string): RedTeamFinding[] {
  const found: RedTeamFinding[] = [];
  for (const obj of parseJsonCandidates(text)) {
    if (!Array.isArray(obj.findings)) continue;
    for (const item of obj.findings) {
      if (typeof item !== 'object' || item === null || Array.isArray(item)) continue;
      const rec = item as Record<string, unknown>;
      const file = typeof rec.file === 'string' ? rec.file.trim() : '';
      const line = typeof rec.line === 'number' && Number.isFinite(rec.line) && rec.line > 0 ? Math.floor(rec.line) : 0;
      const issue = typeof rec.issue === 'string' ? rec.issue.trim() : '';
      const fix = typeof rec.fix === 'string' ? rec.fix.trim() : '';
      if (file && issue) found.push({ file, line, issue, fix: fix || 'Remediate securely' });
    }
    if (found.length > 0) return found;
  }
  return found;
}

function dedupeRedTeamFindings(stage2: ScanFinding[], red: RedTeamFinding[]): { stage2Keys: Set<string>; uniqueRed: RedTeamFinding[] } {
  const stage2Keys = new Set(stage2.map(scanFindingKey));
  const stage2FileCats = new Set(stage2.map((f) => `${normPath(f.file)}:${f.category}`));
  const seen = new Set(stage2Keys);
  const uniqueRed: RedTeamFinding[] = [];
  for (const rf of red) {
    const file = normPath(rf.file), cat = inferFindingCategory(rf.issue);
    if (cat !== 'other' && rf.line === 0 && stage2FileCats.has(`${file}:${cat}`)) continue;
    const key = cat === 'other' ? `${file}:${rf.line}:other:${rf.issue.toLowerCase().slice(0, 40)}` : `${file}:${rf.line}:${cat}`;
    if (seen.has(key)) continue;
    seen.add(key);
    uniqueRed.push(rf);
  }
  return { stage2Keys, uniqueRed };
}

export function formatScorecard(card: OrchestratorScorecard): string {
  const lines = [
    `=== sniper-cli Scorecard (${card.ok ? 'PASS' : 'FAIL'}) ===`,
    `Requirements Verified: ${card.requirementsVerified}/${card.requirementsTotal}`,
    `Security Findings Patched: ${card.securityFindingsPatched}/${card.securityFindingsFound} (remaining: ${card.remainingScanFindings.length})`,
    `Build/Test Status: ${card.buildTestStatus}`,
    `Provider: ${card.activeProvider} (fallbacks: ${card.fallbackCount})`,
    `Tokens: ${card.tokensUsed.total} (prompt ${card.tokensUsed.prompt}, completion ${card.tokensUsed.completion})`,
    `Bouncer Rounds: ${card.bouncerRoundsUsed}`,
  ];
  if (card.mediaOk !== undefined) {
    lines.push(`Media Verification: ${card.mediaOk ? 'ok' : 'failed'}`);
  }
  return lines.join('\n');
}

async function buildRedTeamContext(projectRoot: string, files: string[]): Promise<string> {
  const sections: string[] = [];
  for (const rel of files.slice(0, 12)) {
    try {
      const read = await smartRead(projectRoot, rel, { maxFullLines: 80, maxRangeLines: 80 });
      if (read.mode === 'full' && read.content !== undefined) {
        const snippet = read.content.length <= 1200 ? read.content : `${read.content.slice(0, 1200)}\n...`;
        sections.push(`File: ${rel} (${read.totalLines}L)\n${snippet}`);
      } else if (read.outline) {
        const syms = read.outline.symbols.slice(0, 15).map((s) => `${s.kind}:${s.name}@${s.line}`).join(', ');
        sections.push(`File: ${rel} (${read.totalLines}L outline) [${syms}]`);
      }
    } catch {
      sections.push(`File: ${rel}`);
    }
  }
  return sections.join('\n\n');
}

export async function runOrchestrator(opts: OrchestratorOptions): Promise<OrchestratorScorecard> {
  const initialCpTokens: TokenUsage = opts.checkpoint
    ? { ...opts.checkpoint.tokensUsed }
    : { prompt: 0, completion: 0, total: 0 };
  let tokensUsed: TokenUsage = { prompt: 0, completion: 0, total: 0 };
  let fallbackCount = 0;
  let activeProvider = opts.shield.getActiveProviderId() ?? 'unknown';
  const filesChanged = new Set<string>(opts.checkpoint?.completedFiles ?? []);

  const finalize = async (params: {
    checklist: RequirementChecklist;
    requirementsVerified: number;
    requirementsTotal: number;
    securityFindingsFound: number;
    securityFindingsPatched: number;
    remainingScanFindings: ScanFinding[];
    buildTestStatus: OrchestratorScorecard['buildTestStatus'];
    bouncerRoundsUsed: number;
    bouncerPass: boolean;
    mediaOk?: boolean;
  }): Promise<OrchestratorScorecard> => {
    const remainingHigh = params.remainingScanFindings.filter((f) => f.severity === 'high').length;
    const ok = params.bouncerPass && params.buildTestStatus !== 'failed' && remainingHigh === 0 && (params.mediaOk ?? true) && !opts.signal?.aborted;
    const card: OrchestratorScorecard = {
      ok,
      checklist: params.checklist,
      requirementsVerified: params.requirementsVerified,
      requirementsTotal: params.requirementsTotal,
      securityFindingsFound: params.securityFindingsFound,
      securityFindingsPatched: params.securityFindingsPatched,
      remainingScanFindings: params.remainingScanFindings,
      buildTestStatus: params.buildTestStatus,
      activeProvider,
      fallbackCount,
      tokensUsed,
      bouncerRoundsUsed: params.bouncerRoundsUsed,
      ...(params.mediaOk !== undefined ? { mediaOk: params.mediaOk } : {}),
      filesChanged: [...filesChanged],
      summary: '',
    };
    card.summary = formatScorecard(card);
    opts.onToolEvent?.('stage', 'Stage 5 · Scorecard', card.ok ? 'PASS' : 'FAIL', card.ok);
    opts.onEvent?.(card.summary);
    if (opts.checkpoint) {
      opts.checkpoint.status = card.ok ? 'completed' : 'failed';
      opts.checkpoint.completedFiles = [...filesChanged];
      opts.checkpoint.tokensUsed = addUsage(initialCpTokens, tokensUsed);
      if (activeProvider !== 'unknown') opts.checkpoint.activeProviderId = activeProvider;
      opts.checkpoint.updatedAt = new Date().toISOString();
      await saveCheckpoint(opts.checkpoint, opts.vaultDir);
    }
    return card;
  };

  // Stage 0: Contract Lock
  const stage0Res = await opts.shield.chat({
    messages: [
      {
        role: 'system',
        content: 'You are sniper-cli Contract Lock. Extract a compact 5-10 bullet checklist as JSON only: {"mustHaves":["..."],"exclusions":["..."],"checks":["..."]}.',
      },
      { role: 'user', content: opts.task },
    ],
    effort: opts.effort,
    signal: opts.signal,
  });
  tokensUsed = addUsage(tokensUsed, stage0Res.usage);
  fallbackCount += stage0Res.fallbackCount;
  activeProvider = opts.shield.getActiveProviderId() ?? stage0Res.providerId ?? activeProvider;
  const checklist = parseChecklist(stage0Res.content, opts.task);
  const totalItems = checklist.mustHaves.length + checklist.exclusions.length + checklist.checks.length;
  const rawReqTotal = checklist.mustHaves.length + checklist.checks.length;
  const requirementsTotal = rawReqTotal > 0 ? rawReqTotal : checklist.exclusions.length > 0 ? 1 : 0;
  opts.onEvent?.(
    `[Stage 0] Contract locked: ${totalItems} items (${checklist.mustHaves.length} must-haves, ${checklist.exclusions.length} exclusions, ${checklist.checks.length} checks)`,
  );
  opts.onToolEvent?.('stage', 'Stage 0 · Contract Lock', `${totalItems} item(s)`, true);
  if (opts.signal?.aborted) {
    return finalize({ checklist, requirementsVerified: 0, requirementsTotal, securityFindingsFound: 0, securityFindingsPatched: 0, remainingScanFindings: [], buildTestStatus: 'skipped', bouncerRoundsUsed: 0, bouncerPass: false });
  }

  // Stage 1: Lazy Senior Builder
  opts.onEvent?.('[Stage 1] Running builder loop...');
  opts.onToolEvent?.('stage', 'Stage 1 · Builder');
  const builderTask = `${opts.task}\n\n${formatChecklistPrompt(checklist)}`;
  const stage1Res = await runAgentLoop({
    projectRoot: opts.projectRoot,
    task: builderTask,
    mode: 'loop',
    shield: opts.shield,
    maxRetries: opts.maxRetries,
    maxSteps: opts.maxSteps,
    confirm: opts.confirm,
    checkpoint: opts.checkpoint,
    vaultDir: opts.vaultDir,
    onEvent: opts.onEvent,
    onToolEvent: opts.onToolEvent,
    onDiff: opts.onDiff,
    color: opts.color,
    mcp: opts.mcp,
    projectMemory: opts.projectMemory,
    extraSecrets: opts.extraSecrets,
    effort: opts.effort,
    signal: opts.signal,
    onToken: opts.onToken,
    onThinking: opts.onThinking,
  });
  tokensUsed = addUsage(tokensUsed, diffUsage(stage1Res.tokensUsed, initialCpTokens));
  for (const f of stage1Res.filesChanged) filesChanged.add(f);
  let buildTestStatus: OrchestratorScorecard['buildTestStatus'] = stage1Res.testStatus;
  activeProvider = opts.shield.getActiveProviderId() ?? stage1Res.checkpoint.activeProviderId ?? activeProvider;
  if (opts.signal?.aborted) {
    return finalize({ checklist, requirementsVerified: 0, requirementsTotal, securityFindingsFound: 0, securityFindingsPatched: 0, remainingScanFindings: [], buildTestStatus, bouncerRoundsUsed: 0, bouncerPass: false });
  }

  // Stage 2: Zero-Token Local Scan
  opts.onEvent?.('[Stage 2] Running zero-token local scan...');
  const stage2Scan = await scanProjectZeroToken(opts.projectRoot, {
    runBuild: opts.runBuildInScan ?? false,
    confirm: opts.confirm,
    extraSecrets: opts.extraSecrets,
  });
  if (stage2Scan.buildStatus === 'failed') buildTestStatus = 'failed';
  else if (stage2Scan.buildStatus === 'passed' && buildTestStatus === 'skipped') buildTestStatus = 'passed';
  opts.onEvent?.(`[Stage 2] Scanned ${stage2Scan.filesScanned} files (${stage2Scan.findings.length} findings)`);
  opts.onToolEvent?.('stage', 'Stage 2 · Zero-Token Scan', `${stage2Scan.filesScanned} files, ${stage2Scan.findings.length} finding(s)`, stage2Scan.findings.length === 0);
  if (opts.signal?.aborted) {
    return finalize({ checklist, requirementsVerified: 0, requirementsTotal, securityFindingsFound: stage2Scan.findings.length, securityFindingsPatched: 0, remainingScanFindings: stage2Scan.findings, buildTestStatus, bouncerRoundsUsed: 0, bouncerPass: false });
  }

  // Stage 3: Red-Team Hacker Pass
  const projectFiles = await listSourceFiles(opts.projectRoot, { includeTests: false });
  const findingFiles = stage2Scan.findings.map((f) => f.file).filter((f) => f !== '.');
  const candidateSet = new Set<string>([...findingFiles, ...filesChanged, ...projectFiles]);
  const secFiles = [...candidateSet].filter((rel) => isSecurityCriticalFile(rel));
  const orderedSecFiles = [
    ...new Set([...findingFiles, ...[...filesChanged].filter(isSecurityCriticalFile), ...secFiles]),
  ];

  let remainingScanFindings: ScanFinding[] = stage2Scan.findings;
  let securityFindingsFound = stage2Scan.findings.length;
  let securityFindingsPatched = 0;

  if (orderedSecFiles.length > 0 || stage2Scan.findings.length > 0) {
    opts.onEvent?.(`[Stage 3] Red-Team pass on ${orderedSecFiles.length} security-critical file(s)...`);
    opts.onToolEvent?.('stage', 'Stage 3 · Red-Team', `${orderedSecFiles.length} security-critical file(s)`);
    const secContext = await buildRedTeamContext(opts.projectRoot, orderedSecFiles);
    const stage2Summary = stage2Scan.findings.length > 0
      ? stage2Scan.findings.slice(0, 20).map((f) => `- ${f.file}:${f.line} [${f.severity}/${f.category}] ${f.message}`).join('\n')
      : 'None';

    const redRes = await opts.shield.chat({
      messages: [
        {
          role: 'system',
          content: 'You are sniper-cli Red-Team Reviewer. Check SQLi, XSS, broken auth, missing rate limits, and exposed keys. Return JSON only: {"findings":[{"file":"...","issue":"...","fix":"..."}]}.',
        },
        {
          role: 'user',
          content: `Stage 2 findings:\n${stage2Summary}\n\nSecurity-critical context:\n${secContext || 'No matching source files.'}`,
        },
      ],
      effort: opts.effort,
      signal: opts.signal,
    });
    tokensUsed = addUsage(tokensUsed, redRes.usage);
    fallbackCount += redRes.fallbackCount;
    activeProvider = opts.shield.getActiveProviderId() ?? redRes.providerId ?? activeProvider;

    const { stage2Keys, uniqueRed } = dedupeRedTeamFindings(stage2Scan.findings, parseRedTeamFindings(redRes.content));
    securityFindingsFound = stage2Keys.size + uniqueRed.length;
    if (opts.signal?.aborted) {
      return finalize({ checklist, requirementsVerified: 0, requirementsTotal, securityFindingsFound, securityFindingsPatched, remainingScanFindings, buildTestStatus, bouncerRoundsUsed: 0, bouncerPass: false });
    }

    if (stage2Keys.size > 0 || uniqueRed.length > 0) {
      opts.onEvent?.(`[Stage 3] Patching ${securityFindingsFound} unique security finding(s)...`);
      opts.onToolEvent?.('stage', 'Stage 3 · Security Patch', `${securityFindingsFound} unique finding(s)`);
      const patchLines = [
        ...stage2Scan.findings.slice(0, 20).map((f) => `- ${f.file}:${f.line} [${f.category}] ${f.message}`),
        ...uniqueRed.slice(0, 15).map((f) => `- ${f.file}${f.line > 0 ? `:${f.line}` : ''}: ${f.issue} -> ${f.fix}`),
      ];
      const patchRes = await runAgentLoop({
        projectRoot: opts.projectRoot,
        task: `Apply surgical patches to fix these security findings, then re-verify tests:\n${patchLines.join('\n')}`,
        mode: 'loop',
        shield: opts.shield,
        maxRetries: 2,
        maxSteps: 8,
        confirm: opts.confirm,
        vaultDir: opts.vaultDir,
        onEvent: opts.onEvent,
        onToolEvent: opts.onToolEvent,
        onDiff: opts.onDiff,
        color: opts.color,
        mcp: opts.mcp,
        projectMemory: opts.projectMemory,
        extraSecrets: opts.extraSecrets,
        effort: opts.effort,
        signal: opts.signal,
        onToken: opts.onToken,
        onThinking: opts.onThinking,
      });
      tokensUsed = addUsage(tokensUsed, patchRes.tokensUsed);
      for (const f of patchRes.filesChanged) filesChanged.add(f);
      if (patchRes.testStatus !== 'skipped') buildTestStatus = patchRes.testStatus;

      const postScan = await scanProjectZeroToken(opts.projectRoot, {
        runBuild: opts.runBuildInScan ?? false,
        confirm: opts.confirm,
        extraSecrets: opts.extraSecrets,
      });
      remainingScanFindings = postScan.findings;
      if (postScan.buildStatus === 'failed') buildTestStatus = 'failed';
      const postKeys = new Set(postScan.findings.map(scanFindingKey));
      const stage2Patched = Math.max(0, stage2Keys.size - postKeys.size);
      const touched = new Set(patchRes.filesChanged.map(normPath));
      const redPatched = patchRes.ok
        ? uniqueRed.filter((f) => touched.has(normPath(f.file))).length
        : 0;
      securityFindingsPatched = Math.min(securityFindingsFound, stage2Patched + redPatched);
    }
  } else {
    opts.onEvent?.('[Stage 3] Skipped Red-Team pass (no security-critical files or Stage 2 findings).');
    opts.onToolEvent?.('stage', 'Stage 3 · Red-Team', 'skipped (clean)', true);
  }
  if (opts.signal?.aborted) {
    return finalize({ checklist, requirementsVerified: 0, requirementsTotal, securityFindingsFound, securityFindingsPatched, remainingScanFindings, buildTestStatus, bouncerRoundsUsed: 0, bouncerPass: false });
  }

  // Stage 4: The Bouncer
  opts.onToolEvent?.('stage', 'Stage 4 · Bouncer', `max ${opts.maxBouncerRounds ?? 2} round(s)`);
  const bouncer = await runBouncerAudit({
    projectRoot: opts.projectRoot,
    task: opts.task,
    checklist,
    shield: opts.shield,
    maxRounds: opts.maxBouncerRounds ?? 2,
    mediaPaths: opts.mediaPaths,
    mediaExpected: opts.mediaExpected,
    confirm: opts.confirm,
    vaultDir: opts.vaultDir,
    onEvent: opts.onEvent,
    onDiff: opts.onDiff,
    color: opts.color,
    probe: opts.probe,
  });
  tokensUsed = addUsage(tokensUsed, bouncer.tokensUsed);
  for (const f of bouncer.filesChanged) filesChanged.add(f);
  activeProvider = opts.shield.getActiveProviderId() ?? activeProvider;

  // Stage 5: Honest Scorecard
  const requirementsVerified = bouncer.verdict.verified.length > 0
    ? Math.min(requirementsTotal, bouncer.verdict.verified.length)
    : bouncer.verdict.pass && bouncer.verdict.missing.length === 0 && bouncer.verdict.violations.length === 0
      ? requirementsTotal
      : 0;
  const mediaOk = bouncer.mediaVerified.length > 0
    ? bouncer.mediaVerified.every((m) => m.ok)
    : undefined;
  return finalize({
    checklist,
    requirementsVerified,
    requirementsTotal,
    securityFindingsFound,
    securityFindingsPatched,
    remainingScanFindings,
    buildTestStatus,
    bouncerRoundsUsed: bouncer.roundsUsed,
    bouncerPass: bouncer.verdict.pass,
    ...(mediaOk !== undefined ? { mediaOk } : {}),
  });
}
