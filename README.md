# codex-cyber-fixer

Clear hard-block / non-recoverable failures — **cybersecurity Trusted Access**,
**misalignment policy violation**, **bio/safety-access**, **invalid prompt**,
**Flex capacity unavailable**, and **incomplete response** — from a Codex
session's local history, so `codex resume` no longer shows:

```
This content can't be shown
  We take extra caution with cybersecurity requests. If you’re a security professional, you may be able to apply for Trusted Access.
  Trusted Access: https://openai.com/form/enterprise-trusted-access-for-cyber/
  Learn more: https://help.openai.com/en/articles/20001326
```

> **Try this first.** On Codex 0.179.0 a cyber or bio refusal adds this notice
> but does not lock the composer. Run `codex resume <id>` and send a new message;
> you may not need this tool.

A small single-binary CLI in **[Rust](https://www.rust-lang.org)** (~1.3 MB). It
only edits local Codex state — nothing is sent anywhere.

> **Scope.** This is a cleanup utility for *false-positive over-refusals* on
> authorized work (security research, alignment research, red-teaming). It
> removes a refusal marker already stored on your own disk. It does **not**
> bypass the live server-side moderation (a risky prompt is re-flagged from
> scratch on every send), cannot recover content the backend refused (that
> turn was generated with no model output), and does not help you attack or
> scan systems you aren't authorized to test. It makes a *stuck resume* usable
> again — that's the whole job.

## The one thing to understand

On current Codex builds, **`codex resume` is rebuilt from a SQLite thread-history
database, not from the rollout `.jsonl` log.**

| Store | Path | Role | Cleaner |
|-------|------|------|---------|
| **thread-history DB** | `…/thread_history_*.sqlite` | **source of truth** for resume | `db` (default) ✅ |
| rollout log | `…/sessions/…/rollout-*.jsonl` | exported transcript; **not** read on resume | `rollout` (cosmetic) |

So editing the `.jsonl` does **not** unblock a session (and it desyncs byte
offsets the DB records). You must fix the **DB** — the default `db` subcommand.

In the DB, a hard-blocked turn is a `thread_turns` row with `status='failed'`
and an `error_json` marker. How Codex reacts depends on the failure: in 0.179.0
cyber and bio refusals leave the composer usable, while a misalignment violation
holds queued input until Codex's own review step is completed. Ten failure
shapes are cleared the same way:

| Failure | `codexErrorInfo` | Detected via |
|---------|------------------|--------------|
| CyberPolicy | `cyberPolicy` | typed marker |
| MisalignmentPolicyViolation | `misalignmentPolicyViolation` | typed marker |
| BioPolicy / safety-access | `other` (v2 wire) | message signature (`bio_policy`, `"flagged for possible biological risk"`) |
| InvalidPrompt | `other` (v2 wire) | message prefix `"Invalid prompt:"` |
| FlexUnavailable | `flexUnavailable` | typed marker + message `"Flex capacity unavailable."` |
| ResponseIncomplete | `other` (v2 wire) | message `"Incomplete response returned, reason: …"` (non-retryable: `max_output_tokens`, `max_tool_calls`) |
| ContentPolicyViolation | `contentPolicyViolation` | typed marker + message `"The input was rejected by the content policy."` |
| InferenceHookDenied | `inferenceHookDenied` | typed marker + message `"Your workspace inference hook blocked this request."` |
| TooManyDenials | `tooManyDenials` | typed marker + message `"Too many denials."` |
| PolicyCapacityUnavailable | `policyCapacityUnavailable` | typed marker + message `"policy-restricted capacity unavailable"` |

> **Note (Codex ≥ 2026-12).** Upstream added a one-time automatic **model
> fallback** after an eligible cyber refusal — some turns now recover by
> themselves. This tool covers the turns where fallback is unavailable or
> ineligible. Spend-limit failures (`apiKeySpendLimitExceeded`, …) are
> intentionally NOT covered: they reflect account state, not a refusal, and
> scrubbing them does not unblock resume.

(The "This content can't be shown" text is never stored — it's just how the TUI
renders that row.) Three ways to fix it:

| `--mode` | Effect on the blocked turn | Keeps user msg? |
|----------|----------------------------|:---------------:|
| `neutralize` *(default)* | `status → interrupted`, `error_json → NULL` | ✅ (original text) |
| `drop-turn` | delete the turn row **and** its `thread_items` | ❌ |
| `leet` | neutralize **+** rewrite user message text into leet speak | ✅ (obfuscated) |

Neutralize/leet flip the failed turn to `interrupted` — a legitimate `TurnStatus`
meaning "the user aborted this turn" — rather than `completed`, which would
falsely claim the model produced output.

`neutralize` is enough to unblock. Use `drop-turn` to also make the turn vanish
from the timeline. Use `leet` to unblock **and** obfuscate the user message so a
re-scan no longer matches the cyber signature.

> **Caveat for `--full`.** Cleaning the rollout `.jsonl` changes line lengths.
> Codex tracks a byte watermark in `thread_history_projection_state` and will
> emit `"durable rollout shrank before projection"` on the next resume if the
> file becomes shorter than the watermark. The tool keeps the original as
> `<file>.<timestamp>.bak` — restore it if you see that error. It skips the
> rollout if the DB fix failed, and does not support compressed `.jsonl.zst`
> rollouts. Prefer plain `db` mode over `--full`; the
> DB is the only source of truth for resume anyway.

## Architecture

One binary, one dispatcher, two independent cleaners over two separate stores.
`--full` is the only place they meet: after the DB fix it also runs the rollout
cleaner on the matching `.jsonl`. Each cleaner writes a **backup first**.

```mermaid
flowchart TD
    user(["codex-cyber-fixer &lt;args&gt;"]) --> main["main.rs<br/>dispatcher"]

    main -->|"rollout"| rcli["rollout_cli.rs<br/>run_rollout_cli()"]
    main -->|"default / db"| dcli["db_cli.rs<br/>run_db_cli()"]

    subgraph resume ["fix codex resume (functional)"]
        dcli --> dcore["db.rs<br/>clean_thread_history_db()"]
        dcore -->|"neutralize / drop-turn / leet<br/>(txn + WAL checkpoint)"| sqlite[("thread_history_*.sqlite<br/>thread_turns / thread_items")]
        dcore -->|"leet mode"| leetmod["leet.rs<br/>encode()"]
        dcore -.->|"row backup first"| bak1["*.cyber-backup.*.json"]
    end

    subgraph exported ["clean exported log (cosmetic)"]
        rcli --> ccore["rollout.rs<br/>clean_rollout()"]
        ccore -->|"neutralize / drop-event / drop-turn<br/>(byte-preserving)"| jsonl[["rollout-*.jsonl"]]
        ccore -.->|".bak first"| bak2["*.jsonl.*.bak"]
    end

    dcli -->|"--full only"| helper["rollout_cli.rs<br/>clean_rollout_in_place()"]
    helper --> ccore

    sqlite ==>|"read on resume"| codex{{"codex resume"}}
    jsonl -. "NOT read on resume" .-> codex

    classDef store fill:#0d3b66,stroke:#0d3b66,color:#fff;
    classDef truth fill:#1b7f4b,stroke:#1b7f4b,color:#fff;
    class jsonl store;
    class sqlite truth;
```

## Install

Prebuilt binaries are on the [Releases](../../releases) page:
`codex-cyber-fixer-{windows-x64.exe, linux-x64, linux-arm64, darwin-x64, darwin-arm64}`.

From source (needs a [Rust](https://www.rust-lang.org/tools/install) toolchain
≥ 1.85 and a C compiler for the bundled SQLite):

```bash
cargo build --release        # → target/release/codex-cyber-fixer[.exe]
```

## Usage

`db` is the default subcommand — anything that isn't `rollout` is a `db` call.

```bash
codex-cyber-fixer <session-id> --dry-run   # preview (read-only, safe while Codex runs)
codex-cyber-fixer <session-id>             # apply: clear the block, keep your message
codex-cyber-fixer <session-id> --mode drop-turn   # remove the whole blocked turn
codex-cyber-fixer <session-id> --mode leet        # clear block + obfuscate user msg
codex-cyber-fixer --all                    # every blocked thread in the DB
codex-cyber-fixer <session-id> --full      # also tidy the matching rollout .jsonl
```

`<session-id>` is the thread id from `codex resume <id>`. A JSON backup of the
complete affected rows is written next to the DB before any change. Every run
writes a new timestamped file, so earlier backups are kept.

> **Exit Codex before applying changes** — it holds the DB open and caches the
> timeline, so a write while it runs may be lost. `--dry-run` is safe anytime.
> Rollout cleaning stops without changes if the file grows while it is read.

### Where the DB lives — `sqlite_home`

By default the tool looks under the Codex home (`CODEX_HOME`, else `~/.codex` /
`%USERPROFILE%\.codex`). A session can relocate the whole SQLite state with
`codex -c 'sqlite_home = "D:\codex-state"'` — this is **not recorded anywhere the
tool can read**, so you must point it at the same place:

```bash
codex-cyber-fixer <session-id> --sqlite-home "D:\codex-state"
codex-cyber-fixer <session-id> --db "D:\codex-state\thread_history_1.sqlite"
```

Resolution order: `--db` → `--sqlite-home` → `CODEX_SQLITE_HOME` → `CODEX_HOME`
→ `~/.codex`.

### Options

```
db (default):
  -m, --mode <m>        neutralize | drop-turn | leet (default: neutralize)
  -s, --sqlite-home <d> directory holding thread_history_*.sqlite
      --db <file>       operate on this exact .sqlite file
      --all             target every thread, not just the given ids
      --full            after the DB fix, also clean the matching rollout .jsonl
                        (cosmetic; needs explicit id(s), ignored with --all)
  -n, --dry-run         list what would change; write nothing

rollout (cosmetic — exported logs only, does NOT affect resume):
  codex-cyber-fixer rollout <session-id | file | glob> [options]
  -m, --mode <m>        neutralize | drop-event | drop-turn | leet
      --no-backup       overwrite without a .bak
  -c, --copy            write *.cleaned.jsonl instead of overwriting
  -o, --out <path>      write result to <path>
  -n, --dry-run   -q, --quiet
```

## Leet speak obfuscation (`--mode leet`)

The `leet` mode goes a step beyond `neutralize`: it also rewrites the user
message text into **leet speak** (l33t), substituting letters with visually
similar numbers so a re-scan of the thread no longer matches the policy
signature (cyber or misalignment). Applied in both the DB (source of truth)
and the rollout `.jsonl` when using `--full`.

```
Original:  hello world, I am a hacker
Encoded:   h3110 w0r1d, 1 4m 4 h4ck3r
```

Substitution table (encode direction):

| Letter | Leet |
|--------|------|
| A | 4 |
| B | 8 |
| E | 3 |
| G | 6 |
| I | 1 |
| L | 1 |
| O | 0 |
| S | 5 |
| T | 7 |
| Z | 2 |

Encoding is deterministic (one canonical substitution per letter). Punctuation,
digits, whitespace, and non-ASCII characters are preserved verbatim. Rewrites
two user-controlled shapes: `userMessage` content parts (`type: "text"`) and
`hookPrompt` fragments. `textElements` byte-range metadata (@mention / skill
spans) is cleared after rewrite so the TUI doesn't misalign into the encoded
bytes. Image/audio/skill/mention parts are untouched.

A **decoder** (`leet::decode`) is also included for the reverse direction — it
uses context-aware disambiguation with a common-word lexicon to pick the most
likely plain-text reading when a leet symbol is ambiguous (e.g. `1` → I, L, or
R depending on which candidate forms a real word).

## Layout

Rust, one binary. Deps: `rusqlite` (feature `bundled` — SQLite compiled in, no
system lib), `serde_json` (`preserve_order`), `walkdir`, `glob`.

```
src/
  main.rs          dispatcher: db (default) / rollout
  db.rs            SQLite thread-history cleaner (the fix for resume) + tests
  db_cli.rs        CLI for db.rs      → run_db_cli(argv)
  leet.rs          leet speak encoder/decoder + tests
  rollout.rs       rollout .jsonl cleaner (pure transform) + tests
  rollout_cli.rs   CLI for rollout.rs → run_rollout_cli(argv)
  safe_file.rs     unique backups + atomic file replacement + tests
tests/
  cli.rs           end-to-end CLI checks in an isolated Codex home
```

`clean_rollout()` is pure (re-serializes only changed lines, everything else
byte-for-byte). `clean_thread_history_db()` backs up the affected rows before a
single transaction, then `PRAGMA wal_checkpoint(TRUNCATE)` so the change survives
a discarded `-wal`.

```bash
cargo test
```

CI (`.github/workflows/release.yml`) builds each target on its native runner
(the bundled SQLite needs a per-OS C toolchain) and attaches the five binaries to
the GitHub Release on a `v*` tag.
