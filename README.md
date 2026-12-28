# sniper-cli

A 100% local, zero-account, **zero-runtime-dependency** terminal agentic coding CLI built in TypeScript (ESM) for Node.js 20+.

Works across **Linux, macOS, Windows, and Termux (Android)** using only Node built-ins and native `fetch`.

## Key Features

- **Universal BYOK Adapter:** Connect any OpenAI-compatible provider (NVIDIA NIM, OpenRouter, Groq, Ollama, or custom base URL) with live `/models` discovery.
- **Immortal Rate-Limit Shield:** Priority fallback chain across multiple providers/keys on `429`, `5xx`, and network drops; honors `Retry-After` headers + exponential backoff; calm auto-resuming cooldown countdown; fails fast on permanent `401`/`403`/`404` errors across all providers.
- **Security Vault & Outbound Scrubber:** API keys and MCP credentials stay strictly in `~/.sniper-cli/config.json` (`0700` dir / `0600` files) — never inside your project. Outbound requests, tool args, errors, and logs scrub API keys, Bearer tokens, PEM blocks, URL credentials, and `.env` secrets to `[REDACTED]`. Real TTY key input is `*`-masked.
- **Sniper File Engine & Time-Machine `/undo`:** Outline/range reads (`smartRead`), fast `glob`/`grep` repo discovery, Error Chhalni smart log trimming, strict patch-only edits (full writes allowed only for brand-new files), ANSI red/green diffs, symlink-safe path checks, and shadow backups in `.sniper-undo/`.
- **Command Firewall:** Intercepts shell executions and MCP calls. Hard-blocks destructive commands (`rm -rf /`, system writes, piped remote scripts, `.env`/vault exfiltration) and requires explicit `[Allow / Deny]` confirmation for risky operations. Kills full process trees on timeout.
- **Zero-Bloat Media Tool Radar:** Auto-detects locally installed `ffmpeg`, `ffprobe`, `hyperframes`, `edge-tts`, and `piper` (no bundled binaries or paid APIs), applies natural voiceover EQ/compression/loudness normalization, enforces draft-first previews, and verifies outputs via `ffprobe`.
- **Smart Token Diet & Checkpoints:** Saves per-project checkpoints under `~/.sniper-cli/checkpoints/` after every step for `/resume`, and compresses stale turns automatically (or manually via `/compact`).
- **Free-Model Resilience:** Uses native `tool_calls` first and automatically downgrades to a strict JSON-block fallback parser if a provider rejects `tools` schemas.
- **Zero-Dep MCP Connectors:** Built-in JSON-RPC 2.0 client supporting both local `stdio` servers (`shell: false`) and remote Streamable `http`/SSE connectors.

## 30-Second Setup

Requires **Node.js `>= 20.0.0`**.

```bash
npm install
npm run build
npm link
```

Run `sniper` in any project folder to launch the interactive first-run setup (preset or custom base URL -> key -> live `/models` fetch -> ping test -> optional backup provider). Run `sniper --setup` anytime to add more providers.

To run without linking globally:

```bash
node dist/src/index.js
# or directly on POSIX (postbuild sets mode 0755):
./dist/src/index.js
```

## Platform Notes

- **Linux / macOS:** Full POSIX vault permissions (`0700`/`0600`), executable `dist/src/index.js` (`0755`), detached process-group timeout termination, and `*`-masked TTY secret input.
- **Termux (Android):** Zero native addons or runtime packages — install Node.js 20+ via `pkg install nodejs` and run `npm install && npm run build && npm link`. Optional local media tools install cleanly via `pkg install ffmpeg` and `pip install edge-tts`.
- **Windows:** Uses `taskkill /T /F` for subprocess tree cleanup on timeouts. POSIX `chmod` steps are skipped automatically on `win32`; use `npm link` or `node dist/src/index.js`.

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
sniper --version, -v                      Show version (0.1.0)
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
| `/mode [fast\|loop\|orchestrator\|auto]` | Show or change the active mode (persisted in vault). |
| `/plan <task>` | Read-only inspection (`read`, `glob`, `grep`, trusted MCP only; hard-blocks writes/runs). Prompts to approve before executing. |
| `/compact` | Compress older session turns immediately (and update checkpoint if present). |
| `/clear` | Reset session history and clear the saved checkpoint for this project. |
| `/undo` | Restore the previous shadow snapshot from `.sniper-undo/`. |
| `/providers [add \| remove <id>]` | List configured providers (keys masked), add a provider, or remove one. |
| `/mcp [list \| add \| remove \| test] [name]` | Manage local `stdio` and remote `http` MCP connectors (header/env values never printed). |
| `/resume` | Resume the saved checkpoint for the current project. |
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

```bash
npm run typecheck   # tsc --noEmit
npm run build       # tsc + postbuild chmod 0755 on dist/src/index.js
npm test            # build + node --test dist/test/*.test.js
```

Vault override for isolated runs: set `SNIPER_HOME=/path/to/isolated-vault`.

## License

MIT — see [LICENSE](./LICENSE).
