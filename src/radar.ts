import { execFile } from 'node:child_process';
import fs from 'node:fs/promises';

export interface ToolStatus {
  available: boolean;
  path?: string;
  version?: string;
}

export interface MediaRadarReport {
  ffmpeg: ToolStatus;
  ffprobe: ToolStatus;
  hyperframes: ToolStatus;
  tts: {
    edgeTts: ToolStatus;
    piper: ToolStatus;
    preferred: 'edge-tts' | 'piper' | null;
  };
  readyForVideo: boolean;
  readyForVoiceover: boolean;
  missingHints: string[];
}

export type ExecProbe = (
  cmd: string,
  args: string[],
) => Promise<{ stdout: string; stderr: string; exitCode: number }>;

export interface MediaExpectation {
  minDurationSec?: number;
  maxDurationSec?: number;
  width?: number;
  height?: number;
  requireAudio?: boolean;
  requireVideo?: boolean;
}

export interface MediaVerification {
  ok: boolean;
  sizeBytes: number;
  durationSec?: number;
  width?: number;
  height?: number;
  hasAudio: boolean;
  hasVideo: boolean;
  formatName?: string;
  errors: string[];
}

const VOICE_WARMTH_CHAIN =
  'highpass=f=80,equalizer=f=180:width_type=q:width=1.2:g=2.5,equalizer=f=3200:width_type=q:width=1.5:g=1.8,equalizer=f=7500:width_type=q:width=2:g=-1.5,acompressor=threshold=-18dB:ratio=3:attack=15:release=180:makeup=2,loudnorm=I=-16:TP=-1.5:LRA=11';

const execFileProbe: ExecProbe = (cmd, args) =>
  new Promise((resolve) => {
    execFile(cmd, args, { timeout: 10_000, maxBuffer: 2 * 1024 * 1024 }, (err, stdout, stderr) => {
      if (err) {
        const code = typeof err.code === 'number' ? err.code : 1;
        resolve({ stdout: stdout ?? '', stderr: stderr || err.message, exitCode: code });
        return;
      }
      resolve({ stdout: stdout ?? '', stderr: stderr ?? '', exitCode: 0 });
    });
  });

function firstLine(text: string): string | undefined {
  return text
    .split(/\r?\n/)
    .map((line) => line.trim())
    .find((line) => line.length > 0);
}

async function probeTool(name: string, versionFlag: string, probe: ExecProbe): Promise<ToolStatus> {
  const locator = process.platform === 'win32' ? 'where' : 'which';
  const loc = await probe(locator, [name]);
  if (loc.exitCode !== 0) return { available: false };

  const toolPath = firstLine(loc.stdout);
  if (!toolPath) return { available: false };

  const ver = await probe(name, [versionFlag]);
  const version = firstLine(ver.stdout) ?? firstLine(ver.stderr);
  return {
    available: true,
    path: toolPath,
    ...(version ? { version } : {}),
  };
}

export async function detectMediaTools(opts?: { probe?: ExecProbe }): Promise<MediaRadarReport> {
  const probe = opts?.probe ?? execFileProbe;
  const [ffmpeg, ffprobe, hyperframes, edgeTts, piper] = await Promise.all([
    probeTool('ffmpeg', '-version', probe),
    probeTool('ffprobe', '-version', probe),
    probeTool('hyperframes', '--version', probe),
    probeTool('edge-tts', '--version', probe),
    probeTool('piper', '--version', probe),
  ]);

  const preferred: 'edge-tts' | 'piper' | null = edgeTts.available
    ? 'edge-tts'
    : piper.available
      ? 'piper'
      : null;
  const readyForVideo = ffmpeg.available && ffprobe.available;
  const readyForVoiceover = readyForVideo && preferred !== null;
  const missingHints: string[] = [];

  if (!readyForVideo) {
    missingHints.push('Install FFmpeg (includes ffprobe): apt install ffmpeg | brew install ffmpeg | winget install Gyan.FFmpeg');
  }
  if (!hyperframes.available) {
    missingHints.push('Optional: install HyperFrames CLI for HTML/CSS motion composition renders.');
  }
  if (preferred === null) {
    missingHints.push('Install free TTS: pip install edge-tts (neural, no API key) or piper-tts (offline local).');
  }

  return {
    ffmpeg,
    ffprobe,
    hyperframes,
    tts: { edgeTts, piper, preferred },
    readyForVideo,
    readyForVoiceover,
    missingHints,
  };
}

export function buildVoiceWarmthFilterChain(): string {
  return VOICE_WARMTH_CHAIN;
}

export function buildVoiceEnhanceArgs(inputAudio: string, outputAudio: string): string[] {
  return ['-y', '-i', inputAudio, '-af', VOICE_WARMTH_CHAIN, '-ar', '44100', outputAudio];
}

export function buildDraftPreviewArgs(
  inputPath: string,
  outputPath: string,
  opts?: { durationSec?: number; width?: number; fps?: number },
): string[] {
  const width = opts?.width ?? 640;
  const fps = opts?.fps ?? 15;
  const args = ['-y', '-i', inputPath];
  if (opts?.durationSec !== undefined) {
    args.push('-t', String(opts.durationSec));
  }
  args.push(
    '-vf',
    `scale=${width}:-2,fps=${fps}`,
    '-c:v',
    'libx264',
    '-preset',
    'ultrafast',
    '-crf',
    '32',
    '-c:a',
    'aac',
    '-b:a',
    '96k',
    outputPath,
  );
  return args;
}

export function buildTtsArgs(
  engine: 'edge-tts' | 'piper',
  text: string,
  outputAudio: string,
  opts?: { voice?: string; modelPath?: string },
): string[] {
  if (engine === 'edge-tts') {
    return ['--text', text, '--voice', opts?.voice ?? 'en-US-AriaNeural', '--write-media', outputAudio];
  }
  if (!opts?.modelPath) {
    throw new Error('Piper TTS requires opts.modelPath.');
  }
  return ['--model', opts.modelPath, '--output_file', outputAudio];
}

interface FfprobeStream {
  codec_type?: unknown;
  width?: unknown;
  height?: unknown;
  duration?: unknown;
}

interface FfprobeJson {
  streams?: unknown;
  format?: {
    duration?: unknown;
    format_name?: unknown;
  };
}

export async function verifyMediaOutput(
  filePath: string,
  expected?: MediaExpectation,
  opts?: { probe?: ExecProbe },
): Promise<MediaVerification> {
  const errors: string[] = [];
  let sizeBytes = 0;

  try {
    const stat = await fs.stat(filePath);
    sizeBytes = stat.size;
    if (!stat.isFile()) {
      return { ok: false, sizeBytes, hasAudio: false, hasVideo: false, errors: ['Path is not a regular file'] };
    }
    if (sizeBytes === 0) {
      return { ok: false, sizeBytes: 0, hasAudio: false, hasVideo: false, errors: ['Output file is empty (0 bytes)'] };
    }
  } catch (err) {
    return {
      ok: false,
      sizeBytes: 0,
      hasAudio: false,
      hasVideo: false,
      errors: [`File not accessible: ${err instanceof Error ? err.message : String(err)}`],
    };
  }

  const probe = opts?.probe ?? execFileProbe;
  const res = await probe('ffprobe', [
    '-v',
    'quiet',
    '-print_format',
    'json',
    '-show_format',
    '-show_streams',
    filePath,
  ]);
  if (res.exitCode !== 0) {
    return {
      ok: false,
      sizeBytes,
      hasAudio: false,
      hasVideo: false,
      errors: [`ffprobe failed (exit ${res.exitCode}): ${res.stderr.trim() || 'unknown error'}`],
    };
  }

  let parsed: FfprobeJson;
  try {
    parsed = JSON.parse(res.stdout) as FfprobeJson;
  } catch (err) {
    return {
      ok: false,
      sizeBytes,
      hasAudio: false,
      hasVideo: false,
      errors: [`Invalid ffprobe JSON: ${err instanceof Error ? err.message : String(err)}`],
    };
  }

  const streams: FfprobeStream[] = Array.isArray(parsed.streams) ? (parsed.streams as FfprobeStream[]) : [];
  const audioStream = streams.find((s) => s.codec_type === 'audio');
  const videoStream = streams.find((s) => s.codec_type === 'video');
  const hasAudio = audioStream !== undefined;
  const hasVideo = videoStream !== undefined;
  const width = typeof videoStream?.width === 'number' ? videoStream.width : undefined;
  const height = typeof videoStream?.height === 'number' ? videoStream.height : undefined;
  const formatName = typeof parsed.format?.format_name === 'string' ? parsed.format.format_name : undefined;

  const rawDuration = parsed.format?.duration ?? videoStream?.duration ?? audioStream?.duration;
  const parsedDuration = rawDuration !== undefined ? Number(rawDuration) : NaN;
  const durationSec = Number.isFinite(parsedDuration) ? parsedDuration : undefined;

  if (expected?.requireAudio && !hasAudio) {
    errors.push('Expected audio stream, but none found.');
  }
  if (expected?.requireVideo && !hasVideo) {
    errors.push('Expected video stream, but none found.');
  }
  if (expected?.minDurationSec !== undefined && (durationSec === undefined || durationSec < expected.minDurationSec)) {
    errors.push(`Duration ${durationSec ?? 'unknown'}s is below minimum ${expected.minDurationSec}s.`);
  }
  if (expected?.maxDurationSec !== undefined && (durationSec === undefined || durationSec > expected.maxDurationSec)) {
    errors.push(`Duration ${durationSec ?? 'unknown'}s exceeds maximum ${expected.maxDurationSec}s.`);
  }
  if (expected?.width !== undefined && width !== expected.width) {
    errors.push(`Width ${width ?? 'unknown'} does not match expected ${expected.width}.`);
  }
  if (expected?.height !== undefined && height !== expected.height) {
    errors.push(`Height ${height ?? 'unknown'} does not match expected ${expected.height}.`);
  }

  return {
    ok: errors.length === 0,
    sizeBytes,
    ...(durationSec !== undefined ? { durationSec } : {}),
    ...(width !== undefined ? { width } : {}),
    ...(height !== undefined ? { height } : {}),
    hasAudio,
    hasVideo,
    ...(formatName !== undefined ? { formatName } : {}),
    errors,
  };
}
