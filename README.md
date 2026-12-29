# sniper-cli

A 100% local, zero-account, **zero-runtime-dependency** terminal agentic coding CLI built in TypeScript (ESM) for Node.js 20+.

Works across **Windows (CMD & PowerShell), macOS, Linux, and Termux (Android)** using only Node built-ins and native `fetch`.

## 1-Command Install

Requires **Node.js `>= 20.0.0`** only — **no `git` required, zero flags needed**:

- **Termux / Linux / macOS:**

```bash
curl -fsSL https://raw.githubusercontent.com/Lucky-A645/sniper-cli/main/install.sh | sh
```

- **Windows (PowerShell):**

```powershell
irm https://raw.githubusercontent.com/Lucky-A645/sniper-cli/main/install.ps1 | iex
```

*(Both installers download the pre-built release tarball to a temp directory first, avoiding npm 12+ `EALLOWREMOTE`. If using a direct remote URL with npm 12+ instead, pass `--allow-remote`:)*

```bash
npm install -g --allow-remote https://github.com/Lucky-A645/sniper-cli/releases/latest/download/sniper-cli.tgz
```

Then run from any project folder:

```bash
sniper
```

`sniper` opens straight into the clean workspace UI with no setup wall — run `/connect` anytime to pick a provider A–Z (or Custom Provider) with live model discovery and `*`-masked key entry.

### Platform Compatibility

Release tarballs ship pre-compiled `dist/src/*` with zero install-time scripts and zero runtime dependencies:

| Platform | Prerequisites | Notes |
| :--- | :--- | :--- |
| **Windows (CMD & PowerShell)** | Node.js 20+ | Run `install.ps1` (PowerShell) or `npm install -g --allow-remote <url>` (CMD/PowerShell). Uses `taskkill /T /F` for subprocess tree cleanup on timeouts; POSIX `chmod` steps are skipped automatically. |
| **macOS** | Node.js 20+ | Full POSIX vault permissions (`0700`/`0600`), detached process-group timeout cleanup, and `*`-masked TTY key input. |
| **Linux** | Node.js 20+ | Full POSIX vault permissions (`0700`/`0600`), executable bin (`0755`), detached process-group timeout cleanup, and `*`-masked TTY key input. |
| **Termux (Android)** | `pkg install nodejs` | Zero native addons or runtime packages; Termux 42-col responsive layout. Optional local media tools: `pkg install ffmpeg` and `pip install edge-tts`. |

*(Git is only needed if you are contributing from source.)*

## What's New in v0.4.0

- **Full-Screen Alternate-Screen Canvas:** Runs inside an alternate-screen terminal workspace (`\x1b[?1049h` / `\x1b[?1049l`) with clean restoration on exit and plain unstyled output for `-p`/`--print`/`--non-interactive`.
- **Borderless Pixel Mascot Hero:** Clean 4-line top header pairing the `SNIPER-BUDDY` pixel mascot with active version, connection status, mode, and project path — zero box borders.
- **Pinned Bottom Dock & Upward `/` / `@` Popups:** Keeps the divider-framed `❯ ` prompt and mode bar anchored at the bottom while `/` slash-command and `@file` autocomplete popups rise cleanly above the dock without overlapping the hero.
- **`Shift+Tab` Mode Cycling:** Instantly cycle `auto → fast → loop → orchestrator → plan → auto` right from the prompt without losing your typed draft.
- **`/theme [sniper|oled|amber|minimal]`:** New crimson-coral/warm-amber `sniper` default theme alongside true-black `oled`, `amber`, and plain no-ANSI `minimal` presets.
- **`PageUp` / `PageDown` Scrollback:** Scroll smoothly through long session transcripts inside the viewport while keeping the header and dock pinned.
- **Termux Node 24 Exit Fix:** Single persistent `SessionInput` TTY stream eliminates premature exits after boot reveal and keeps input alive across overlays, confirmations, and prompts.

## Key Features

- **Universal Multi-Protocol BYOK Adapter:** Connect 16 built-in presets or any custom endpoint speaking **OpenAI**, **Anthropic**, or **Gemini** native wire protocols (`x-goog-api-key` header only, never `?key=`) with live model discovery and real SSE token + reasoning streaming.
- **Immortal Rate-Limit Shield:** Priority fallback chain across multiple providers/keys on `429`, `5xx`, and network drops; honors `Retry-After` headers + exponential backoff; calm auto-resuming cooldown countdown; fails fast on permanent `401`/`403`/`404` errors across all providers.
- **Security Vault & Outbound Scrubber:** API keys and MCP credentials stay strictly in `~/.sniper-cli/config.json` (`0700` dir / `0600` files) — never inside your project. Outbound requests, tool args, errors, and logs scrub API keys, Bearer tokens, PEM blocks, URL credentials, and `.env` secrets to `[REDACTED]`. Real TTY key input is `*`-masked.
- **Sniper File Engine, Parallel Tools & Time-Machine `/undo`:** Outline/range reads (`smartRead`), fast `glob`/`grep` repo discovery, concurrent read-only tool execution, Error Chhalni smart log trimming, strict patch-only edits (full writes allowed only for brand-new files), ANSI red/green diffs (`/diff`), symlink-safe path checks, and shadow backups in `.sniper-undo/`.
- **Command Firewall & SSRF-Safe Web/Subagent Tools:** Intercepts shell executions and MCP calls — hard-blocks destructive commands (`rm -rf /`, system writes, piped remote scripts, `.env`/vault exfiltration) and requires explicit `[Allow / Deny]` confirmation for risky operations. Built-in `web_fetch` blocks private/loopback/metadata IPs, and read-only `subagent` delegates exploration cleanly.
- **Zero-Bloat Media Tool Radar:** Auto-detects locally installed `ffmpeg`, `ffprobe`, `hyperframes`, `edge-tts`, and `piper` (no bundled binaries or paid APIs), applies natural voiceover EQ/compression/loudness normalization, enforces draft-first previews, and verifies outputs via `ffprobe`.
- **Smart Token Diet & Multi-Session Checkpoints:** Saves per-project checkpoints under `~/.sniper-cli/checkpoints/` for multi-session `/resume`, and compresses stale turns automatically (or manually via `/compact`).
- **Free-Model Resilience:** Uses native `tool_calls` first and automatically downgrades to a strict JSON-block fallback parser if a provider rejects `tools` schemas.
- **Zero-Dep MCP Connectors:** Built-in JSON-RPC 2.0 client supporting both local `stdio` servers (`shell: false`) and remote Streamable `http`/SSE connectors.

## Modes

Switch anytime with `--mode <mode>` or `/mode <mode>`:

| Mode | Behavior |
| :--- | :--- |
| `fast` | Surgical sniper edits without running build/test verification (lowest token cost). |
| `loop` | Edits + auto-detected build/test run (Web/Next/Vite/React, Node, Python, Android/Gradle) + trimmed error auto-fix loop (default max `3` retries). |
| `orchestrator` | Full 5-stage pipeline: **Stage 0** Contract Lock -> **Stage 1** Builder Loop -> **Stage 2** Zero-Token Static Scan -> **Stage 3** Red-Team Security Pass (security-critical files only) -> **Stage 4** The Bouncer Requirement Judge (`2`-round cap + `ffprobe` check) -> **Stage 5** Honest Scorecard. |
| `auto` | Default zero-token heuristic router choosing `fast`, `loop`, or `orchestrator` from your prompt. |

## CLI Flags, `@file` Mentions & Pipe Mode

```text
sniper --help, -h                         Show help
sniper --version, -v                      Show version (0.4.0)
sniper --setup                            Run interactive provider setup
sniper --non-interactive                  Print status bar & exit (useful for checks)
sniper --mode <fast|loop|orchestrator|auto>
sniper -p, --print, --task <prompt>       Run a single prompt and exit
```

- **`@file` mentions:** Reference files directly in prompts (e.g., `explain @src/vault.ts`). Small files attach in full; large files attach outline-only. Emails (`user@example.com`) are ignored, secrets are scrubbed, and path traversal is blocked.
- **Piped `stdin`:** Pipe noisy build or runtime logs directly — logs are trimmed via Error Chhalni before sending:

```bash
npm test 2>&1 | sniper -p "fix the failing test"
```

## Slash Commands

| Command | Action |
| :--- | :--- |
| `/connect` | Open the A–Z searchable provider picker (or Custom Provider) with `*`-masked key entry. |
| `/model [name]` | Show or switch the active provider model quickly. |
| `/effort [level]` | Show or adjust reasoning effort level. |
| `/theme [sniper\|oled\|amber\|minimal]` | Switch the terminal UI theme (default: `sniper` crimson-coral / warm-amber). |
| `/mode [fast\|loop\|orchestrator\|auto]` | Show or change the active mode (persisted in vault; also cycle with `Shift+Tab`). |
| `/plan <task>` | Read-only inspection (`read`, `glob`, `grep`, `web_fetch`, `subagent`, trusted MCP only; hard-blocks writes/runs). Prompts to approve before executing. |
| `/diff` | Inspect recent pending/applied file diffs cleanly. |
| `/init` | Generate starter project context (`SNIPER.md`). |
| `/doctor` | Run local environment, vault, provider, and tool health diagnostics. |
| `/compact` | Compress older session turns immediately (and update checkpoint if present). |
| `/clear` | Reset session history and clear the saved checkpoint for this project. |
| `/undo` | Restore the previous shadow snapshot from `.sniper-undo/`. |
| `/providers [add \| remove <id>]` | List configured providers (keys masked), add a provider (`/connect`), or remove one. |
| `/mcp [list \| add \| remove \| test] [name]` | Manage local `stdio` and remote `http` MCP connectors (header/env values never printed). |
| `/resume` | List and resume saved multi-session checkpoints for the current project. |
| `/<custom> [args]` | Run a reusable Markdown prompt template from `.sniper/commands/<custom>.md`. |
| `/help` | Show CLI flags and available slash commands. |
| `/exit`, `/quit` | Exit cleanly and shut down spawned MCP child processes. |

## Project Memory (`SNIPER.md`) & Custom Commands

- **`SNIPER.md`:** Place project rules in `<projectRoot>/SNIPER.md` and/or global rules in `~/.sniper-cli/SNIPER.md`. Content is auto-loaded into the system prompt, scrubbed for secrets, and capped at `4000` characters.
- **Custom Slash Commands:** Add `<name>.md` files in `<projectRoot>/.sniper/commands/` (overrides `~/.sniper-cli/commands/<name>.md`). Optional `description: ...` frontmatter or the first `# Heading` becomes the help label. Use `{{args}}` or `$ARGUMENTS` for argument substitution.

```markdown
---
description: Audit staged diff for regressions
---
Review these changes carefully and list only real bugs: {{args}}
```

## MCP Connector Setup (`/mcp`)

Manage connectors interactively with `/mcp add` or edit `~/.sniper-cli/config.json` (`0600` permissions). Secrets in `env` and `headers` are automatically included in the outbound secret scrubber.

```json
{
  "mcpServers": {
    "local-notes": {
      "transport": "stdio",
      "command": "node",
      "args": ["./scripts/notes-mcp.mjs"],
      "env": { "NOTES_TOKEN": "replace-me" },
      "trusted": false
    },
    "remote-docs": {
      "transport": "http",
      "url": "https://mcp.example.com/mcp",
      "headers": { "Authorization": "Bearer replace-me" },
      "trusted": true
    }
  }
}
```

- Set `"trusted": false` (default) to require `[Allow / Deny]` Firewall confirmation before every `tools/call`.
- Use `/mcp test <name>` to verify connectivity and inspect discovered tools without exposing secrets.

## Development & Tests

*Contributors only:* `git clone https://github.com/Lucky-A645/sniper-cli.git && cd sniper-cli && npm install`

```bash
npm run typecheck   # tsc --noEmit
npm run build       # tsc + postbuild chmod 0755 on dist/src/index.js
npm test            # build + node --test dist/test/*.test.js
```

Vault override for isolated runs: set `SNIPER_HOME=/path/to/isolated-vault`.

## License

MIT — see [LICENSE](./LICENSE).
