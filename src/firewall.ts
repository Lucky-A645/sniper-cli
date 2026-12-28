import { execFile, spawn } from 'node:child_process';
import path from 'node:path';

export type FirewallVerdict = 'allow' | 'confirm' | 'block';
export type FirewallRisk = 'low' | 'medium' | 'high' | 'critical';

export interface FirewallAssessment {
  command: string;
  verdict: FirewallVerdict;
  risk: FirewallRisk;
  reasons: string[];
}

export interface ExecuteOptions {
  cwd: string;
  timeoutMs?: number;
  maxOutputBytes?: number;
  confirm?: (assessment: FirewallAssessment) => Promise<boolean>;
  env?: NodeJS.ProcessEnv;
}

export interface ExecuteResult {
  executed: boolean;
  blocked: boolean;
  deniedByUser: boolean;
  exitCode: number | null;
  stdout: string;
  stderr: string;
  durationMs: number;
  timedOut: boolean;
  assessment: FirewallAssessment;
}

const VERDICT_RANK: Record<FirewallVerdict, number> = { allow: 0, confirm: 1, block: 2 };
const RISK_RANK: Record<FirewallRisk, number> = { low: 0, medium: 1, high: 2, critical: 3 };

const FORK_BOMB_RE = /:\s*\(\s*\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:/;
const PIPE_REMOTE_EXEC_RE =
  /\b(?:curl|wget)\b[^|\n;]*\|\s*(?:sudo\s+)?(?:env\s+)?(?:sh|bash|zsh|dash|ksh|ash|fish|python3?|node|perl|ruby)\b/i;
const PROCESS_SUB_REMOTE_RE =
  /\b(?:bash|sh|zsh|dash|ksh|python3?|node|perl|ruby)\s+<\(\s*(?:curl|wget)\b/i;
const PWSH_REMOTE_EXEC_RE =
  /\b(?:iwr|invoke-webrequest|irm|invoke-restmethod)\b[^|\n;]*\|\s*(?:iex|invoke-expression)\b/i;
const EXFIL_NET_RE = /\b(?:curl|wget|nc|ncat|netcat|scp|sftp|rsync)\b/i;
const EXFIL_SECRET_RE = /(?:\.sniper-cli\b|(?<![A-Za-z0-9_])\.env(?:\.[A-Za-z0-9_-]+)?(?![A-Za-z0-9_]))/i;
const SYS_PATH_RE = /^\/(?:etc|boot|usr|sys|proc|bin|sbin|lib|lib64)(?:\/|$)|^\/dev\/(?:sd|nvme)/;
const SYS_REDIRECT_RE =
  />{1,2}\s*['"]?(?:\/(?:etc|boot|usr|sys|proc|bin|sbin|lib|lib64)(?:\/|$|\s|['"])|\/dev\/(?:sd|nvme))/;
const CRITICAL_RM_TARGETS = new Set([
  '/', '/*', '//*', '.', './', './*', '*', '..', '../*',
  '~', '~/', '~/*', '$HOME', '${HOME}', '$HOME/', '${HOME}/*',
  '/etc', '/boot', '/usr', '/sys', '/proc', '/bin', '/sbin', '/lib', '/lib64', '/dev', '/root',
]);

function record(
  state: { verdict: FirewallVerdict; risk: FirewallRisk; reasons: string[] },
  verdict: FirewallVerdict,
  risk: FirewallRisk,
  reason: string,
): void {
  if (VERDICT_RANK[verdict] > VERDICT_RANK[state.verdict]) state.verdict = verdict;
  if (RISK_RANK[risk] > RISK_RANK[state.risk]) state.risk = risk;
  if (!state.reasons.includes(reason)) state.reasons.push(reason);
}

function splitSegments(command: string): string[] {
  const segments: string[] = [];
  let buf = '';
  let quote: "'" | '"' | null = null;

  const flush = (): void => {
    const trimmed = buf.trim();
    if (trimmed) segments.push(trimmed);
    buf = '';
  };

  for (let i = 0; i < command.length; i++) {
    const ch = command[i]!;
    const next = command[i + 1];

    if (quote === "'") {
      buf += ch;
      if (ch === "'") quote = null;
      continue;
    }
    if (ch === '\\' && next !== undefined) {
      buf += ch + next;
      i++;
      continue;
    }
    if (quote === '"') {
      buf += ch;
      if (ch === '"') quote = null;
      continue;
    }
    if (ch === "'" || ch === '"') {
      quote = ch;
      buf += ch;
      continue;
    }
    if (ch === ';' || ch === '\n' || ch === '\r') {
      flush();
      continue;
    }
    if ((ch === '&' && next === '&') || (ch === '|' && next === '|')) {
      flush();
      i++;
      continue;
    }
    if (ch === '|') {
      flush();
      continue;
    }
    buf += ch;
  }
  flush();
  return segments;
}

function extractSubstitutions(command: string): string[] {
  const found: string[] = [];
  let i = 0;
  while (i < command.length) {
    if (command[i] === "'" ) {
      i = command.indexOf("'", i + 1);
      if (i === -1) break;
      i++;
      continue;
    }
    if (command[i] === '$' && command[i + 1] === '(') {
      let depth = 1;
      let j = i + 2;
      while (j < command.length && depth > 0) {
        if (command[j] === '(') depth++;
        else if (command[j] === ')') depth--;
        j++;
      }
      if (depth === 0) found.push(command.slice(i + 2, j - 1));
      i = j;
      continue;
    }
    if (command[i] === '`') {
      const end = command.indexOf('`', i + 1);
      if (end > i) {
        found.push(command.slice(i + 1, end));
        i = end + 1;
        continue;
      }
    }
    i++;
  }
  return found;
}

function tokenize(segment: string): string[] {
  const tokens: string[] = [];
  let buf = '';
  let quote: "'" | '"' | null = null;

  for (let i = 0; i < segment.length; i++) {
    const ch = segment[i]!;
    if (quote) {
      if (ch === quote) quote = null;
      else if (ch === '\\' && quote === '"' && i + 1 < segment.length) buf += segment[++i]!;
      else buf += ch;
      continue;
    }
    if (ch === "'" || ch === '"') {
      quote = ch;
      continue;
    }
    if (/\s/.test(ch)) {
      if (buf) {
        tokens.push(buf);
        buf = '';
      }
      continue;
    }
    if (ch === '\\' && i + 1 < segment.length) {
      buf += segment[++i]!;
      continue;
    }
    buf += ch;
  }
  if (buf) tokens.push(buf);
  return tokens;
}

function stripEnvPrefixes(tokens: string[]): string[] {
  let idx = 0;
  while (idx < tokens.length && /^[A-Za-z_][A-Za-z0-9_]*=/.test(tokens[idx]!)) {
    idx++;
  }
  return tokens.slice(idx);
}

function isCriticalRmTarget(raw: string): boolean {
  const t = raw.trim();
  if (CRITICAL_RM_TARGETS.has(t)) return true;
  if (/^\/+\*?$/.test(t)) return true;
  if (/^\$\{?HOME\}?\/?\*?$/.test(t)) return true;
  if (/^~\/?\*?$/.test(t)) return true;
  const norm = t.startsWith('/') ? path.posix.normalize(t) : t;
  if (norm === '/' || norm === '/*') return true;
  if (/^\/(?:etc|boot|usr|sys|proc|bin|sbin|lib|lib64)(?:\/.*)?$/.test(norm)) return true;
  if (/^\/dev\/(?:sd|nvme)/.test(norm)) return true;
  return false;
}

function assessSegment(
  segment: string,
  state: { verdict: FirewallVerdict; risk: FirewallRisk; reasons: string[] },
  depth: number,
): void {
  if (SYS_REDIRECT_RE.test(segment)) {
    record(state, 'block', 'critical', 'Redirect writes into a protected system path');
  }

  const tokens = stripEnvPrefixes(tokenize(segment));
  if (tokens.length === 0) return;

  const cmd = tokens[0]!;
  const cmdLower = cmd.toLowerCase();
  const args = tokens.slice(1);
  const rest = args.join(' ');

  // Inspect inline shell payloads such as `bash -c "rm -rf /"`.
  if (
    depth < 3 &&
    (cmdLower === 'sh' || cmdLower === 'bash' || cmdLower === 'zsh' || cmdLower === 'dash')
  ) {
    const cIdx = args.findIndex((a) => /^-[a-zA-Z]*c$/.test(a));
    if (cIdx >= 0 && args[cIdx + 1]) {
      assessString(args[cIdx + 1]!, state, depth + 1);
    }
  }

  if (cmdLower === 'rm') {
    let recursive = false;
    let force = false;
    let afterDashDash = false;
    const targets: string[] = [];

    for (const arg of args) {
      if (!afterDashDash && arg === '--') {
        afterDashDash = true;
        continue;
      }
      if (!afterDashDash && arg.startsWith('--')) {
        if (arg === '--recursive') recursive = true;
        else if (arg === '--force') force = true;
        else if (arg === '--no-preserve-root') {
          record(state, 'block', 'critical', 'rm --no-preserve-root is blocked');
        }
        continue;
      }
      if (!afterDashDash && arg.startsWith('-') && arg.length > 1) {
        if (/[rR]/.test(arg)) recursive = true;
        if (arg.includes('f')) force = true;
        continue;
      }
      targets.push(arg);
    }

    if (targets.some((t) => SYS_PATH_RE.test(t.startsWith('/') ? path.posix.normalize(t) : t))) {
      record(state, 'block', 'critical', 'rm targeting system path is blocked');
    } else if (recursive && force && targets.some(isCriticalRmTarget)) {
      record(state, 'block', 'critical', 'Recursive force delete targeting root, home, current dir, or wildcard is blocked');
    } else if (recursive) {
      record(state, 'confirm', 'high', 'Recursive deletion requires confirmation');
    }
    return;
  }

  if (cmdLower === 'rmdir' || cmdLower === 'rd') {
    const hasS = args.some((a) => a.toLowerCase() === '/s');
    const hasQ = args.some((a) => a.toLowerCase() === '/q');
    const hitsDrive = args.some((a) => /^[a-zA-Z]:\\?$/.test(a) || a === '\\' || a === '*');
    if (hasS && hasQ && hitsDrive) {
      record(state, 'block', 'critical', 'Windows recursive delete on drive root or wildcard is blocked');
    } else if (hasS) {
      record(state, 'confirm', 'high', 'Recursive directory removal requires confirmation');
    }
    return;
  }

  if (cmdLower === 'del' && args.some((a) => a.toLowerCase() === '/s')) {
    record(state, 'confirm', 'high', 'Recursive file deletion requires confirmation');
    return;
  }

  if (/^(?:mkfs(?:\.[a-z0-9]+)?|fdisk|parted|sfdisk|wipefs|mkswap)$/.test(cmdLower)) {
    record(state, 'block', 'critical', `Disk/filesystem destructive command (${cmd}) is blocked`);
    return;
  }
  if (cmdLower === 'dd' && /\bof=\/dev\//i.test(rest)) {
    record(state, 'block', 'critical', 'dd writing directly to a device node is blocked');
    return;
  }
  if (cmdLower === 'format' && /^[a-z]:/i.test(args[0] ?? '')) {
    record(state, 'block', 'critical', 'Disk format command is blocked');
    return;
  }
  if (cmdLower === 'shutdown' || cmdLower === 'reboot' || cmdLower === 'halt' || cmdLower === 'poweroff') {
    record(state, 'block', 'critical', `System power command (${cmd}) is blocked`);
    return;
  }
  if (cmdLower === 'init' && (args[0] === '0' || args[0] === '6')) {
    record(state, 'block', 'critical', `System runlevel transition (init ${args[0]}) is blocked`);
    return;
  }
  if (cmdLower === 'tee' && args.some((a) => SYS_PATH_RE.test(a))) {
    record(state, 'block', 'critical', 'tee writing into a system path is blocked');
    return;
  }
  if (cmdLower === 'mv' || cmdLower === 'unlink' || cmdLower === 'truncate') {
    if (args.some((a) => !a.startsWith('-') && SYS_PATH_RE.test(a))) {
      record(state, 'block', 'critical', `${cmd} targeting a system path is blocked`);
      return;
    }
  }
  if (cmdLower === 'cp') {
    const positional = args.filter((a) => !a.startsWith('-'));
    const dest = positional[positional.length - 1];
    if (dest && SYS_PATH_RE.test(dest)) {
      record(state, 'block', 'critical', 'cp destination inside a system path is blocked');
      return;
    }
  }

  if (cmdLower === 'chmod' || cmdLower === 'chown') {
    const recursive = args.some((a) => a === '--recursive' || (/^-[a-zA-Z]*R/.test(a)));
    const targetsRoot = args.some((a) => a === '/' || a === '/*');
    const worldWritable = args.some((a) => /^0?777$/.test(a) || a === 'a+rwx');
    if (recursive && targetsRoot && (cmdLower === 'chown' || worldWritable)) {
      record(state, 'block', 'critical', `Recursive ${cmd} on root is blocked`);
    } else if (recursive) {
      record(state, 'confirm', 'high', `Recursive ${cmd} requires confirmation`);
    }
    return;
  }

  if (cmdLower === 'sudo' || cmdLower === 'su' || cmdLower === 'doas' || cmdLower === 'runas') {
    record(state, 'confirm', 'high', `Privilege escalation (${cmd}) requires confirmation`);
    if (depth < 3 && args.length > 0 && (cmdLower === 'sudo' || cmdLower === 'doas')) {
      assessSegment(args.join(' '), state, depth + 1);
    }
    return;
  }

  if (cmdLower === 'git') {
    const sub = args[0]?.toLowerCase();
    const gitRest = args.slice(1);
    if (sub === 'push' && gitRest.some((a) => a === '-f' || a === '--force' || a === '--force-with-lease')) {
      record(state, 'confirm', 'high', 'git push --force requires confirmation');
    } else if (sub === 'reset' && gitRest.includes('--hard')) {
      record(state, 'confirm', 'high', 'git reset --hard requires confirmation');
    } else if (
      sub === 'clean' &&
      gitRest.some((a) => a === '--force' || (/^-[a-zA-Z]*f/.test(a) && /[dD]/.test(a)))
    ) {
      record(state, 'confirm', 'high', 'git clean -fd requires confirmation');
    } else if (sub === 'checkout' && gitRest.includes('--') && gitRest.includes('.')) {
      record(state, 'confirm', 'high', 'git checkout -- . discards changes and requires confirmation');
    }
    return;
  }

  if (cmdLower === 'npm' && args[0] === 'publish') {
    record(state, 'confirm', 'high', 'npm publish requires confirmation');
    return;
  }
  if (
    cmdLower === 'apt' ||
    cmdLower === 'apt-get' ||
    cmdLower === 'yum' ||
    cmdLower === 'dnf' ||
    cmdLower === 'pacman' ||
    (cmdLower === 'brew' && args[0] === 'install') ||
    (cmdLower === 'pkg' && args[0] === 'install')
  ) {
    record(state, 'confirm', 'medium', `System package operation (${cmd}) requires confirmation`);
    return;
  }
  if (
    (cmdLower === 'pip' || cmdLower === 'pip3') &&
    args[0] === 'install' &&
    !cmd.toLowerCase().includes('venv')
  ) {
    record(state, 'confirm', 'medium', 'Global pip install requires confirmation');
    return;
  }

  if (cmdLower === 'kill' && args.some((a) => a === '-9' || a === '-KILL' || a === '-SIGKILL')) {
    record(state, 'confirm', 'high', 'Forceful process kill (-9) requires confirmation');
    return;
  }
  if (cmdLower === 'killall' || cmdLower === 'pkill') {
    record(state, 'confirm', 'high', `Bulk process termination (${cmd}) requires confirmation`);
    return;
  }

  if (cmdLower === 'wget') {
    record(state, 'confirm', 'medium', 'Network download (wget) requires confirmation');
    return;
  }
  if (cmdLower === 'curl' && args.some((a) => /^-[a-zA-Z]*[oO]$/.test(a) || a === '--output' || a === '--remote-name')) {
    record(state, 'confirm', 'medium', 'Network download (curl output) requires confirmation');
    return;
  }

  if (cmdLower === 'eval') {
    record(state, 'confirm', 'medium', 'Dynamic eval execution requires confirmation');
    return;
  }
  if (cmdLower === 'node' && args.some((a) => a === '-e' || a === '--eval')) {
    record(state, 'confirm', 'medium', 'Inline node -e execution requires confirmation');
    return;
  }
  if ((cmdLower === 'python' || cmdLower === 'python3') && args.includes('-c')) {
    record(state, 'confirm', 'medium', `Inline ${cmd} -c execution requires confirmation`);
  }
}

function assessString(
  command: string,
  state: { verdict: FirewallVerdict; risk: FirewallRisk; reasons: string[] },
  depth: number,
): void {
  if (FORK_BOMB_RE.test(command)) {
    record(state, 'block', 'critical', 'Fork bomb pattern is blocked');
  }
  if (PIPE_REMOTE_EXEC_RE.test(command) || PROCESS_SUB_REMOTE_RE.test(command) || PWSH_REMOTE_EXEC_RE.test(command)) {
    record(state, 'block', 'critical', 'Piped or process-substituted remote script execution is blocked');
  }
  if (EXFIL_NET_RE.test(command) && EXFIL_SECRET_RE.test(command)) {
    record(state, 'block', 'critical', 'Potential .env or .sniper-cli exfiltration via network tool is blocked');
  }

  for (const sub of extractSubstitutions(command)) {
    if (depth < 3) assessString(sub, state, depth + 1);
  }
  for (const seg of splitSegments(command)) {
    assessSegment(seg, state, depth);
  }
}

export function assessCommand(command: string): FirewallAssessment {
  const state: { verdict: FirewallVerdict; risk: FirewallRisk; reasons: string[] } = {
    verdict: 'allow',
    risk: 'low',
    reasons: [],
  };

  if (command.trim().length > 0) {
    assessString(command, state, 0);
  }

  return {
    command,
    verdict: state.verdict,
    risk: state.risk,
    reasons: state.reasons,
  };
}

export async function executeGuarded(command: string, opts: ExecuteOptions): Promise<ExecuteResult> {
  const assessment = assessCommand(command);

  if (assessment.verdict === 'block') {
    return {
      executed: false,
      blocked: true,
      deniedByUser: false,
      exitCode: null,
      stdout: '',
      stderr: `Firewall blocked: ${assessment.reasons.join('; ')}`,
      durationMs: 0,
      timedOut: false,
      assessment,
    };
  }

  if (assessment.verdict === 'confirm') {
    if (!opts.confirm) {
      return {
        executed: false,
        blocked: true,
        deniedByUser: true,
        exitCode: null,
        stdout: '',
        stderr: 'Firewall denied: confirmation required',
        durationMs: 0,
        timedOut: false,
        assessment,
      };
    }
    const allowed = await opts.confirm(assessment);
    if (!allowed) {
      return {
        executed: false,
        blocked: true,
        deniedByUser: true,
        exitCode: null,
        stdout: '',
        stderr: 'Firewall denied: user rejected command',
        durationMs: 0,
        timedOut: false,
        assessment,
      };
    }
  }

  const timeoutMs = opts.timeoutMs ?? 60_000;
  const maxOutputBytes = opts.maxOutputBytes ?? 256 * 1024;
  const start = Date.now();

  return new Promise<ExecuteResult>((resolve) => {
    let settled = false;
    let timedOut = false;
    let stdoutLen = 0;
    let stderrLen = 0;
    let stdoutTrunc = false;
    let stderrTrunc = false;
    const stdoutChunks: Buffer[] = [];
    const stderrChunks: Buffer[] = [];
    let killTimer: NodeJS.Timeout | undefined;

    const finish = (executed: boolean, exitCode: number | null, extraErr?: string): void => {
      if (settled) return;
      settled = true;
      clearTimeout(timeoutTimer);
      if (killTimer) clearTimeout(killTimer);
      let stdout = Buffer.concat(stdoutChunks).toString('utf8');
      let stderr = Buffer.concat(stderrChunks).toString('utf8');
      if (stdoutTrunc) stdout += '\n... (output truncated)';
      if (stderrTrunc) stderr += '\n... (output truncated)';
      if (extraErr) stderr = stderr ? `${stderr}\n${extraErr}` : extraErr;
      resolve({
        executed,
        blocked: false,
        deniedByUser: false,
        exitCode,
        stdout,
        stderr,
        durationMs: Date.now() - start,
        timedOut,
        assessment,
      });
    };

    const child = spawn(command, {
      cwd: opts.cwd,
      shell: true,
      detached: process.platform !== 'win32',
      env: opts.env,
      stdio: ['ignore', 'pipe', 'pipe'],
    });

    const killTree = (signal: NodeJS.Signals): void => {
      const pid = child.pid;
      if (process.platform === 'win32') {
        if (pid !== undefined) {
          execFile('taskkill', ['/pid', String(pid), '/T', '/F'], () => {});
        }
        child.kill(signal);
        return;
      }
      if (pid !== undefined) {
        try {
          process.kill(-pid, signal);
          return;
        } catch (err) {
          if ((err as NodeJS.ErrnoException).code === 'ESRCH') return;
        }
      }
      child.kill(signal);
    };

    const timeoutTimer = setTimeout(() => {
      timedOut = true;
      killTree('SIGTERM');
      killTimer = setTimeout(() => {
        killTree('SIGKILL');
      }, 3000);
      killTimer.unref();
    }, timeoutMs);

    child.stdout.on('data', (chunk: Buffer) => {
      if (stdoutTrunc) return;
      const remaining = maxOutputBytes - stdoutLen;
      if (chunk.length > remaining) {
        if (remaining > 0) stdoutChunks.push(chunk.subarray(0, remaining));
        stdoutLen = maxOutputBytes;
        stdoutTrunc = true;
      } else {
        stdoutChunks.push(chunk);
        stdoutLen += chunk.length;
      }
    });

    child.stderr.on('data', (chunk: Buffer) => {
      if (stderrTrunc) return;
      const remaining = maxOutputBytes - stderrLen;
      if (chunk.length > remaining) {
        if (remaining > 0) stderrChunks.push(chunk.subarray(0, remaining));
        stderrLen = maxOutputBytes;
        stderrTrunc = true;
      } else {
        stderrChunks.push(chunk);
        stderrLen += chunk.length;
      }
    });

    child.on('error', (err) => {
      finish(false, null, err.message);
    });

    child.on('close', (code) => {
      finish(true, code);
    });
  });
}
