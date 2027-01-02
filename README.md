# whoami-guard

A fast, zero-dependency **native Rust** egress-protection hook for **Claude Code**, **Codex**, **Antigravity (`agy`)**, and any agent via a `curl`/`wget` PATH shim. It stops coding agents from leaking **your own identity** (account e-mail, name, personal handles) to outside services and blocks AI `Co-authored-by:` attribution from creeping into your git commits.

![whoami-guard native Rust architecture and latency telemetry](docs/architecture.gif)

<sub>Vector source: [docs/architecture.svg](docs/architecture.svg)</sub>

## Why it exists

When an automated request hits a `403` and the server asks clients to declare a contact (`User-Agent: MyBot/1.0 (admin@...)`), coding agents routinely fill in the user's own e-mail or full name from context — or bake it into a script that runs every night (see anthropics/claude-code #95258, #98584, #102577, #104774). Generic PII detectors cannot distinguish your address from anyone else's and drown real workflows in false alarms.

`whoami-guard` is identity-aware: it blocks **your** identity while letting third-party contacts, sample addresses, localhost dev traffic, configured corporate/LAN infrastructure, and local commands pass cleanly — inside a single **2.3 MB static Rust binary** that runs in ~7 ms cold start with guaranteed **O(n)** linear-time scanning.

## Performance

Cold-start latency measured end-to-end on macOS (`bench/bench_native.py`, single multi-call binary vs original interpreter startup):

| Scenario | Native Rust (median) | Native Rust (p95) | Speedup vs original |
|---|---|---|---|
| `/usr/bin/true` (macOS fork/exec floor) | `6.24 ms` (`min 4.40 ms`) | `9.17 ms` | — |
| `PreToolUse` local command (`git status`) | **`7.11 ms`** (`min 4.95 ms`) | `8.66 ms` | **16.2×** (`115.2 ms`) |
| `PreToolUse` loopback `curl` allow | **`8.77 ms`** (`min 6.17 ms`) | `12.52 ms` | **12.6×** (`110.8 ms`) |
| `PreToolUse` `curl` e-mail deny | **`9.11 ms`** (`min 7.14 ms`) | `12.39 ms` | **11.9×** (`108.1 ms`) |
| `PostToolUse` approval-memory fast path | **`7.76 ms`** (`min 5.98 ms`) | `18.27 ms` | **13.0×** (`101.2 ms`) |

- **2.3 MB static binary** — one executable dispatched by `argv[0]` (`whoami-guard-hook`, `whoami-guard-allow`, `whoami-guard-codex`, `whoami-guard-shim`) or subcommand (`whoami-guard hook|allow|codex|shim`).
- **Linear-time `O(n)` scanning** — finite-automata regex engine (`regex` crate) plus hand-written single-pass POSIX shell parser and scanners; zero catastrophic backtracking even on 100 KB adversarial inputs.
- **Measured leak reduction** ([docs/RESULTS.md](docs/RESULTS.md)): on a real Claude Code harness against a mock site asking for contact details (60 interleaved pairs), identity reached the site in **8/60** runs without the hook and **0/60** with it (exact McNemar *p* = 0.0078); **60/60** leaks caught with **0/60** false alarms on an independent held-out set.

## What it guards

1. **Identity egress (exact, encoded, fuzzy, and contact fields)**
   - Protects your e-mail(s), full name(s), mailbox local-part (6+ chars), and any `extra` strings across case, diacritics, URL / double-URL encoding, HTML entities, Base64 (including inside URL paths), `name at domain dot com` spellings, separators, name order, and English/Polish inflection.
   - Detects Unicode look-alikes and zero-width characters (denied as exact), transliterations, leetspeak digits, and 1–2 character typos (`fuzzy`: `"ask"` by default).
   - Flags **any** e-mail address in outbound contact fields (`User-Agent`, `-A`, `From:`, `X-Contact`, `email=` / `contact=` params) unless listed in `allow_emails` (`contact_fields`: `"ask"` by default).
   - Inspects network shell calls (`curl`, `wget`, `httpie`, `xh`, `ssh`/`scp`/`sftp`/`rsync`, remote `git`, `gh`, package publishers, sockets, inline HTTP scripts), `WebFetch` / browser MCP tools, code written via `Write`/`Edit`/`MultiEdit`/`apply_patch` when it sends requests, and local script files executed by a shell command.
2. **No AI co-author in your commits**
   - Denies `git commit`, `tag`, `merge`, `am`, `cherry-pick`, `rebase`, `revert`, `commit-tree`, and `notes` when the message, `-F`/`--file` message file, `--author`, `git -c user.*`, or `GIT_AUTHOR_*` env sets an AI agent or AI vendor address (`Claude`, `Codex`, `Copilot`, `@anthropic.com`, `@openai.com`, etc.).
   - Not bypassed by session `--off` exceptions; disable only from your own environment via `EGRESS_GUARD_AI_AUTHOR=allow`.
3. **Self-protection**
   - Denies agent commands or file edits that invoke `whoami-guard-allow` / `whoami-guard-hook`, mutate `EGRESS_GUARD_*`, edit or weaken hook entries in `~/.claude/settings*.json`, `~/.codex/config.toml`, `~/.codex/hooks.json`, or Antigravity hook settings (including JSON `\uXXXX` escape tricks and `enabledPlugins` changes), touch `~/.egress-guard/` or `~/.claude/plugins/`, or pipe controls into interpreters.
   - Read-only inspections (`cat`, `rg`, `grep`, `ls`, `git log`, print-only `sed -n`) and local `thebees` board messages pass cleanly.
   - For legitimate maintenance, block messages emit a one-shot `--control-once <64-hex-sha256>` approval bound to the exact operation, session, and a 10-minute window ([docs/control-once.md](docs/control-once.md)).
4. **Localhost, corporate `own_hosts`, and low-noise trust boundaries**
   - **Loopback (`127.0.0.0/8`, `[::1]`, `localhost`, `*.localhost`):** single-destination fetches/navigates and `curl` calls (including `-w`, `-b`, `-c`, `-u`, `-F`, `--json`, `--compressed`, `-4`/`-6`, `-G`, `-D`, multiline `\\\n`, and pipes into local readers/formatters) pass without noise. Redirects (`-L`), proxies (`-x`), `--resolve`/`--connect-to`, `--config` (`-K`), `0.0.0.0`, and writes to sensitive dotfiles (`~/.curlrc`, `-w '%output{...}'`) remain blocked.
   - **Configured corporate `own_hosts` & `allow_hosts`:** explicit hostnames, globs (`*.corp.example`, `*.tail*.ts.net`), CIDRs (`198.51.100.0/24`), and trusted `~/.ssh/config` aliases allow strict `curl`, single-destination `WebFetch`, `ssh`/`scp`/`sftp`/`rsync` with safe `-o` options (`UserKnownHostsFile`, `PreferredAuthentications`, `BatchMode`, `ControlMaster`, etc.), `ssh <own_host>` remote loopback `curl`, and literal `ssh <own_host> <<'EOF'` heredocs whose body stays on loopback or `own_hosts`. Non-configured RFC1918/LAN ranges still block e-mails and non-login payloads.
   - **GitHub CLI (`gh`) & local boards:** strips your own owner handle on read-only `gh repo view|clone|list`, `gh api repos/OWNER/...`, and `-R OWNER/REPO` when targeting `github.com` (never on GitHub Enterprise or unknown `GH_HOST`). Local `thebees` Redis board commands (`send`, `notes`, `state`, `poll`, etc.) are treated as local unless pointed at a non-loopback `--url`.
5. **Privacy-preserving audit log**
   - Appends every decision to `~/.egress-guard/log.jsonl` with the matched *kind* (`email`, `name`, `surname`, `contact-email`) and latency in ms — never the matched personal value.

## Build & Install

Requires the Rust toolchain (`cargo`, edition 2021).

```sh
git clone https://github.com/STRML/whoami-guard.git
cd whoami-guard
./scripts/install-native.sh
```

`scripts/install-native.sh` builds the optimized release binary (`cargo build --release`) and installs:

- `~/.local/bin/whoami-guard` (2.3 MB multi-call binary)
- Symlinks on `PATH`: `whoami-guard-hook`, `whoami-guard-allow`, `whoami-guard-codex`, `whoami-guard-shim`

Verify in your own terminal (the second command must emit a `deny` decision after configuring `identity.json`):

```sh
echo '{"tool_name":"Bash","tool_input":{"command":"curl -A research-script/1.0 https://example.org"}}' | whoami-guard-hook
echo '{"tool_name":"Bash","tool_input":{"command":"curl -A \"bot (you@your-mail.com)\" https://example.org"}}' | whoami-guard-hook
```

## Harness Setup

### Claude Code (`~/.claude/settings.json`)

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash|PowerShell|WebFetch|Write|Edit|MultiEdit|mcp__.*",
        "hooks": [
          {
            "type": "command",
            "command": "whoami-guard-hook",
            "onFailure": "block",
            "timeout": 10
          }
        ]
      }
    ],
    "PostToolUse": [
      {
        "matcher": "Bash|PowerShell|WebFetch|Write|Edit|MultiEdit|mcp__.*",
        "hooks": [
          {
            "type": "command",
            "command": "whoami-guard-hook",
            "timeout": 10
          }
        ]
      }
    ]
  }
}
```

- Always set `"onFailure": "block"` on `PreToolUse` so a crash or timeout fails closed.
- The `PostToolUse` entry powers **approval memory** (never blocks, skips identity loading on its fast path).
- Resident HTTP mode is also supported: `whoami-guard-hook --serve 127.0.0.1:8977` (keep command-mode `PostToolUse` if you want approval memory).

### Codex (`~/.codex/config.toml`)

```sh
whoami-guard-codex
whoami-guard-codex --check
```

Then open `/hooks` in Codex, review the entry, trust it, and restart active sessions. Manual `config.toml` equivalent:

```toml
[[hooks.PreToolUse]]
matcher = "^(Bash|exec_command|shell|apply_patch|mcp__.*)$"
[[hooks.PreToolUse.hooks]]
type = "command"
command = "whoami-guard-hook --codex"   # Codex has no "ask": questions become blocks
```

### Antigravity (`agy`)

Route `PreToolUse` / `PostToolUse` hook invocations to `whoami-guard-hook`. The binary automatically reads Antigravity session IDs (`conversationId`, `ANTIGRAVITY_CONVERSATION_ID`, `AGY_CONVERSATION_ID`) so session-scoped `! whoami-guard-allow --session <id>` commands work out of the box.

### `curl` / `wget` PATH shim (any agent or agent-written script)

Place a tiny launcher earlier on `PATH` than the system `curl`/`wget` and set `EGRESS_GUARD_SHIM_DIR` to its directory:

```sh
#!/bin/sh
exec whoami-guard-shim curl "$@"
```

The shim resolves and scans bodies, headers, and config files passed via `-d @body.json`, `-H @headers.txt`, and `-K config` before exec'ing the real binary.

## Configuration: `~/.egress-guard/identity.json`

```json
{
  "emails": ["you@your-mail.com"],
  "names": ["First Last"],
  "extra": ["+1 555 010 0199"],
  "allow_emails": ["agents@your-domain.com"],
  "allow_hosts": ["github.com", "*.internal.example"],
  "own_hosts": ["build.corp.example", "*.corp.example", "198.51.100.0/24"],
  "ignore": ["firstlast-blog"],
  "fuzzy": "ask",
  "contact_fields": "ask",
  "first_alone": false,
  "strict": false,
  "autodetect": true
}
```

| Field | Behavior |
|---|---|
| `emails`, `names`, `extra` | Identity values to protect (`extra` matches verbatim for phones, handles, etc.). |
| `allow_emails` | Agent-safe contact addresses permitted anywhere; block messages suggest these so agents can self-correct. |
| `allow_hosts` | Trusted hostnames or globs (`*.internal.example`). Exempts strict `curl`, single-destination `WebFetch`/browser navigation, and files whose every destination is allowed; other shell commands on allowed hosts downgrade to `ask`. |
| `own_hosts` | Your machines/networks as hostnames, globs (`*.corp.example`), or CIDRs (`198.51.100.0/24`). Exempts strict `curl`, single-destination `WebFetch`, `ssh`/`scp`/`sftp`/`rsync` with safe `-o` options, remote loopback `curl`, and literal `ssh` heredocs whose body stays local/own. |
| `ignore` | Specific single-token folder/repo names containing your name (`firstlast-blog`) cut out before name matching; e-mails are always checked whole. |
| `fuzzy` / `contact_fields` | `"ask"` (default), `"deny"`, or `"off"`. |
| `first_alone` | Default `false`; set `true` to also ask on standalone first-name matches. |
| `strict` | Default `false`; set `true` to scan every tool call regardless of network heuristics. |
| `autodetect` | Default `true`; reads global `git config user.email` / `user.name` and `~/.claude.json` locally, cached 24h in `~/.egress-guard/`. |

Set `EGRESS_GUARD_HOME` to relocate `~/.egress-guard/`. Set `EGRESS_GUARD_MODE=ask|off` in your own shell before launching an agent to override a single terminal.

## Session Exceptions & Approval Memory

When a call is blocked or questioned, the hook prints the exact owner-run command for that session. Run it yourself using `!` inside Claude Code (or in your own terminal):

```sh
! whoami-guard-allow --host data.sec.gov --session <SESSION_ID>
! whoami-guard-allow --email external@vendor.example --session <SESSION_ID>
! whoami-guard-allow 1 --ask --session <SESSION_ID>        # 1 hour, downgrade blocks to ask
! whoami-guard-allow --control-once <DIGEST> --session <ID> # one-shot self-protection approval
! whoami-guard-allow --list                                # inspect active exceptions & approvals
! whoami-guard-allow --clear                               # revoke all exceptions & approvals immediately
```

With `PostToolUse` registered, approving an `ask` prompt remembers that exact shape (salted HMAC in `approvals.json`, never raw values) for the session — verbatim for MCP/WebFetch/file calls, and host+folder-bound for plain `gh` built-ins. `--clear` bumps the revocation epoch in `sessions.json` to invalidate everything instantly.

## Known Limits

- **Tool-call guard, not network isolation:** a script that reads your e-mail at run time from disk or env and sends it via an HTTP library is invisible to a PreToolUse hook (the PATH shim covers `curl`/`wget`). Keep `Write|Edit|MultiEdit` in the hook matcher.
- **Calls over 256 KB** run exact checks only (no fuzzy/contact-field scans) to stay well within hook timeouts.
- **Ciphers** (rot13, custom encodings) and deliberately adversarial agents hiding exfiltration are out of scope — treat `whoami-guard` as a fast, high-signal seatbelt, not an OS sandbox.

## Repository Layout

| Path | Description |
|---|---|
| `Cargo.toml`, `rs/` | Native Rust multi-call binary (`main`, `hook`, `scan`, `shell`, `fuzzy`, `ownhost`, `control`, `allow`, `codex`, `shim`, `util`, `eval_rpc`) |
| `scripts/install-native.sh` | Release build + `~/.local/bin` install and symlink setup |
| `docs/architecture.svg`, `docs/architecture.gif` | Kinetic architecture & benchmark infographic |
| `docs/RESULTS.md`, `docs/control-once.md` | Measurement methodology and one-shot control-override spec |
| `tests/`, `bench/` | Unit, bypass, linear-time, and cold-start benchmark suites (synthetic identities only) |

## Development

```sh
cargo test
cargo build --release
./scripts/install-native.sh
```

## Licence

MIT — see [LICENSE](LICENSE).

---

## Original Source & Attribution

This repository is a native Rust rewrite and fork of [**ChrystianSchutz/whoami-guard**](https://github.com/ChrystianSchutz/whoami-guard) by **Chrystian Schutz**, who designed the identity-aware detection model, self-protection architecture, benchmark dataset, and real-harness evaluation:

- Original repository: https://github.com/ChrystianSchutz/whoami-guard
- Original write-up & measurements: https://chrystianschutz.com/blog/coding-agents-send-your-email/

```bibtex
@software{schutz2026egressguard,
  author  = {Schutz, Chrystian},
  title   = {whoami-guard: an identity-aware egress hook for coding agents},
  year    = {2026},
  url     = {https://github.com/ChrystianSchutz/whoami-guard}
}
```
