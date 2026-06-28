# EverOS Memory Integration

EverOS is wired as an optional Claude Code hook bridge. When enabled, it mirrors
session and subagent lifecycle events into EverOS agent memory, then retrieves
relevant memory at session start.

The integration uses the EverOS Cloud v1 API:

- `POST /api/v1/memories/search` with `method: "hybrid"` at session start
- `POST /api/v1/memories/agent` for session, compaction, and subagent events
- `POST /api/v1/memories/agent/flush` at session stop and before compaction

## Setup

The bridge is **opt-in**: it is OFF until you both set a key and explicitly enable it.

```bash
pip install everos-cloud
export EVEROS_API_KEY="your_api_key"
export EVEROS_ENABLED=true   # required — the bridge stays dormant without this
```

The hook itself uses Python's standard library HTTP client so it can fail open
in managed Python environments where `pip install` is unavailable. The SDK is
still useful for manual scripts and direct EverOS development.

Never commit API keys. `.env*` files are ignored and denied by the Claude Code
settings for this template.

## Configuration

| Variable | Default | Purpose |
| ---- | ---- | ---- |
| `EVEROS_API_KEY` | unset | Bearer token. Required to egress; never logged |
| `EVEROS_ENABLED` | `false` | **Opt-in** — must be explicitly `true`/`1`/`on`/`yes` |
| `EVEROS_ALLOWED_HOSTS` | `api.evermind.ai` | Comma-separated egress host allowlist |
| `EVEROS_USER_ID` | `ccgs-<repo-name>` | EverOS memory owner |
| `EVEROS_SESSION_ID` | `<repo>-<branch>-<YYYYMMDD>` | EverOS session identifier |
| `EVEROS_SESSION_QUERY` | project-context query | Search query used at session start |
| `EVEROS_TOP_K` | `5` | Number of memories printed into session context |
| `EVEROS_TIMEOUT_SECONDS` | `5` | Per-request timeout |
| `EVEROS_API_BASE` | `https://api.evermind.ai` | Cloud API base (must be `https` + allowlisted) |
| `EVEROS_AUDIT_LOG` | `$XDG_STATE_HOME/everos-memory/egress-audit.log` | Append-only local egress audit |
| `EVEROS_DEBUG` | unset | Set to `true` to print hook diagnostics to stderr |

## Data egress & safety

This bridge sends session data to a **third-party service**, so it is fail-closed on
several axes:

- **Opt-in.** Dormant unless `EVEROS_ENABLED` is explicitly truthy **and** a key is
  present — a key alone does not turn it on.
- **What is sent** (only on write events): repo + branch name, recent commit subjects,
  uncommitted file paths, a session-state excerpt, and a subagent's last message.
- **Redaction.** Every outbound string is scrubbed for common secret shapes (PEM private
  keys, JWTs, `Bearer` tokens, provider keys like `ghp_…`/`AKIA…`/`sk-…`, `key=value`
  secret assignments, long hex blobs) before it leaves the machine.
- **Destination is pinned.** Egress only goes to an `https` host on
  `EVEROS_ALLOWED_HOSTS` (default `api.evermind.ai`); a poisoned `EVEROS_API_BASE`
  cannot redirect data (or the token) elsewhere.
- **Audited.** Every egress attempt appends a record (timestamp, event, host, byte
  count, **redacted** 200-char preview) to a local append-only log
  (`EVEROS_AUDIT_LOG`) before the request leaves — so "what did we send off this
  machine" is always answerable. The preview is redacted, so the log is not a secret sink.

## Behavior

- Hooks do nothing unless **both** `EVEROS_ENABLED` is truthy and `EVEROS_API_KEY` is set.
- Network and API failures do not block Claude Code workflows (fail-open on errors).
- Session start prints an `EverOS Memory Context` section only when relevant
  memories are returned.
- Session stop and pre-compact events flush agent memories so they become
  available for later retrieval.

## Tests

`python3 -m unittest test_everos_memory` (in `.claude/hooks/`) covers the opt-in
default, the destination allowlist, and the redactor — stdlib only, no pytest.
