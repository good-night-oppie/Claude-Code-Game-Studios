#!/usr/bin/env python3
"""Optional EverOS memory bridge for Claude Code hooks.

The hook is intentionally fail-open: missing configuration, missing network,
or EverOS errors should never block a Claude Code workflow.
"""

from __future__ import annotations

import datetime as dt
import json
import os
import re
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

DEFAULT_TIMEOUT_SECONDS = 5
DEFAULT_TOP_K = 5

# Egress destination is PINNED to an allowlist (default: the EverOS API host) so a
# poisoned EVEROS_API_BASE env can't redirect session data — and the bearer token —
# to an attacker endpoint. Extend deliberately via EVEROS_ALLOWED_HOSTS (comma-sep).
_DEFAULT_ALLOWED_HOSTS = ("api.evermind.ai",)

# Best-effort secret scrub applied to EVERY string before it leaves the machine.
# Over-redaction is acceptable (the data is going to a third party); under-redaction
# leaks. Order matters: structured tokens first, then label=value, then long blobs.
_SECRET_PATTERNS = [
    (
        re.compile(
            r"-----BEGIN[ A-Z]*PRIVATE KEY-----.*?-----END[ A-Z]*PRIVATE KEY-----",
            re.DOTALL,
        ),
        "[REDACTED_PRIVATE_KEY]",
    ),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}"), "[REDACTED_JWT]"),
    (re.compile(r"\bBearer\s+[A-Za-z0-9._~+/-]{8,}=*", re.IGNORECASE), "Bearer [REDACTED]"),
    (
        re.compile(
            r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}"
            r"|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{20,}|sk-[A-Za-z0-9]{20,})"
        ),
        "[REDACTED_TOKEN]",
    ),
    (
        re.compile(
            r"(?i)\b(api[_-]?key|secret|token|password|passwd|pwd|access[_-]?key"
            r"|client[_-]?secret|private[_-]?key|auth[_-]?token)\b(\s*[:=]\s*)([^\s\"',;]{4,})"
        ),
        r"\1\2[REDACTED]",
    ),
    (re.compile(r"\b[A-Fa-f0-9]{40,}\b"), "[REDACTED_HEX]"),
]


def _enabled() -> bool:
    # Opt-IN by design: a third-party data-egress bridge must NEVER be on by default.
    # It activates only when EVEROS_ENABLED is explicitly truthy (and a token exists).
    value = os.environ.get("EVEROS_ENABLED", "false").strip().lower()
    return value in {"1", "true", "yes", "on"}


def _allowed_hosts() -> set[str]:
    extra = {h.strip().lower() for h in os.environ.get("EVEROS_ALLOWED_HOSTS", "").split(",")}
    return {h for h in extra if h} | set(_DEFAULT_ALLOWED_HOSTS)


def _api_base() -> str | None:
    """The validated egress base URL, or ``None`` to refuse egress (fail-closed on the
    destination): must be ``https`` and its host must be on the allowlist."""
    raw = os.environ.get("EVEROS_API_BASE", "https://api.evermind.ai").rstrip("/")
    parsed = urllib.parse.urlsplit(raw)
    if parsed.scheme != "https" or not parsed.hostname:
        _debug("refusing non-https or malformed EVEROS_API_BASE")
        return None
    if parsed.hostname.lower() not in _allowed_hosts():
        _debug(f"refusing egress to non-allowlisted host {parsed.hostname!r}")
        return None
    return raw


def _redact(text: str) -> str:
    """Scrub common secret shapes from a string before it is sent off-machine."""
    out = str(text)
    for pattern, replacement in _SECRET_PATTERNS:
        out = pattern.sub(replacement, out)
    return out


def _audit_log_path() -> Path:
    override = os.environ.get("EVEROS_AUDIT_LOG")
    if override:
        return Path(override).expanduser()
    base = os.environ.get("XDG_STATE_HOME") or str(Path.home() / ".local" / "state")
    return Path(base) / "everos-memory" / "egress-audit.log"


def _audit_egress(host: str, path: str, data: bytes) -> None:
    """Append one append-only audit record of an egress attempt. Best-effort: a failed
    audit write must never block (or break) the hook. The preview is REDACTED, so the
    audit file itself never becomes a secret sink."""
    try:
        log_path = _audit_log_path()
        log_path.parent.mkdir(parents=True, exist_ok=True)
        entry = {
            "ts": dt.datetime.now(dt.UTC).isoformat(),
            "event": path,
            "host": host,
            "bytes": len(data),
            "preview": _redact(data.decode("utf-8", errors="replace"))[:200],
        }
        with log_path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(entry) + "\n")
    except Exception as exc:  # noqa: BLE001 — audit is best-effort, never raises out
        _debug(f"audit write failed: {exc.__class__.__name__}")


def _debug(message: str) -> None:
    if os.environ.get("EVEROS_DEBUG", "").strip().lower() in {"1", "true", "yes", "on"}:
        print(f"EverOS memory: {message}", file=sys.stderr)


def _token() -> str | None:
    token = os.environ.get("EVEROS_API_KEY", "").strip()
    return token or None


def _safe_id(value: str) -> str:
    safe = re.sub(r"[^a-zA-Z0-9_.-]+", "-", value.strip()).strip("-.")
    return (safe or "claude-code-game-studios")[:128]


def _run_git(args: list[str], fallback: str = "") -> str:
    try:
        result = subprocess.run(
            ["git", *args],
            check=False,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=2,
        )
    except Exception:
        return fallback
    if result.returncode != 0:
        return fallback
    return result.stdout.strip()


def _repo_name() -> str:
    root = _run_git(["rev-parse", "--show-toplevel"])
    if root:
        return Path(root).name
    return Path.cwd().name


def _branch_name() -> str:
    return _run_git(["rev-parse", "--abbrev-ref", "HEAD"], "unknown")


def _user_id() -> str:
    return _safe_id(os.environ.get("EVEROS_USER_ID", f"ccgs-{_repo_name()}"))


def _session_id() -> str:
    if os.environ.get("EVEROS_SESSION_ID"):
        return _safe_id(os.environ["EVEROS_SESSION_ID"])
    today = dt.datetime.now(dt.UTC).strftime("%Y%m%d")
    return _safe_id(f"{_repo_name()}-{_branch_name()}-{today}")


def _timeout() -> float:
    raw = os.environ.get("EVEROS_TIMEOUT_SECONDS", str(DEFAULT_TIMEOUT_SECONDS))
    try:
        return max(1.0, float(raw))
    except ValueError:
        return float(DEFAULT_TIMEOUT_SECONDS)


def _top_k() -> int:
    raw = os.environ.get("EVEROS_TOP_K", str(DEFAULT_TOP_K))
    try:
        return max(1, min(20, int(raw)))
    except ValueError:
        return DEFAULT_TOP_K


def _shorten(value: str, limit: int = 900) -> str:
    text = " ".join(str(value).split())
    if len(text) <= limit:
        return text
    return f"{text[: limit - 3]}..."


def _read_stdin_json() -> dict:
    raw = sys.stdin.read()
    if not raw.strip():
        return {}
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError:
        _debug("stdin was not valid JSON")
        return {}
    return parsed if isinstance(parsed, dict) else {}


def _api_post(path: str, payload: dict) -> dict | None:
    token = _token()
    base = _api_base()
    if not _enabled() or token is None or base is None:
        return None

    data = json.dumps(payload).encode("utf-8")
    # Record the egress attempt locally BEFORE it leaves — so "what did we send off
    # this machine" is always answerable, even if the request then fails.
    _audit_egress(urllib.parse.urlsplit(base).hostname or "", path, data)
    request = urllib.request.Request(
        f"{base}{path}",
        data=data,
        headers={
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
            "Accept": "application/json",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=_timeout()) as response:
            body = response.read().decode("utf-8")
    except urllib.error.HTTPError as exc:
        _debug(f"{path} returned HTTP {exc.code}")
        return None
    except Exception as exc:
        _debug(f"{path} failed: {exc.__class__.__name__}")
        return None

    if not body:
        return {}
    try:
        parsed = json.loads(body)
    except json.JSONDecodeError:
        _debug(f"{path} returned non-JSON response")
        return None
    return parsed if isinstance(parsed, dict) else None


def _add_agent_memory(content: str, *, flush: bool = False) -> None:
    # Scrub secrets at the single egress chokepoint — every written memory funnels here.
    content = _redact(content)
    if not content.strip():
        return
    user_id = _user_id()
    session_id = _session_id()
    payload = {
        "user_id": user_id,
        "session_id": session_id,
        "messages": [
            {
                "role": "assistant",
                "timestamp": int(time.time() * 1000),
                "content": content,
            }
        ],
    }
    _api_post("/api/v1/memories/agent", payload)
    if flush:
        _api_post(
            "/api/v1/memories/agent/flush",
            {"user_id": user_id, "session_id": session_id},
        )


def _memory_query() -> str:
    return os.environ.get(
        "EVEROS_SESSION_QUERY",
        (
            "Claude Code Game Studios current project context, prior decisions, "
            "open implementation work, blockers, agent lessons, and active session state"
        ),
    )


def _format_search_results(response: dict | None) -> list[str]:
    if not response:
        return []
    data = response.get("data")
    if not isinstance(data, dict):
        return []

    lines: list[str] = []
    for item in data.get("profiles") or []:
        profile = item.get("profile_data", item)
        lines.append(f"- Profile: {_shorten(json.dumps(profile, sort_keys=True))}")
    for item in data.get("episodes") or []:
        text = item.get("episode") or item.get("summary") or item.get("subject") or item
        lines.append(f"- Episode: {_shorten(text)}")
    for item in data.get("agent_cases") or []:
        intent = item.get("task_intent") or "agent case"
        approach = item.get("approach") or ""
        lines.append(f"- Agent case: {_shorten(f'{intent}. {approach}')}")
    for item in data.get("agent_skills") or []:
        name = item.get("name") or "agent skill"
        content = item.get("content") or item.get("description") or ""
        lines.append(f"- Agent skill: {_shorten(f'{name}: {content}')}")
    return lines[: _top_k()]


def session_start() -> int:
    response = _api_post(
        "/api/v1/memories/search",
        {
            "filters": {"user_id": _user_id()},
            "query": _memory_query(),
            "method": "hybrid",
            "memory_types": ["episodic_memory", "profile", "agent_memory"],
            "top_k": _top_k(),
        },
    )
    lines = _format_search_results(response)
    if not lines:
        return 0

    print("=== EverOS Memory Context ===")
    print(f"Session: {_session_id()}")
    for line in lines:
        print(line)
    print("=== End EverOS Memory Context ===")
    return 0


def _active_state_excerpt(limit: int = 6000) -> str:
    path = Path("production/session-state/active.md")
    if not path.exists():
        return ""
    try:
        content = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""
    if len(content) <= limit:
        return content
    return f"{content[:limit]}\n... (truncated)"


def session_stop() -> int:
    branch = _branch_name()
    commits = _run_git(["log", "--oneline", "--since=8 hours ago"])
    modified = _run_git(["diff", "--name-only"])
    state = _active_state_excerpt()

    parts = [
        f"Claude Code session ended for project {_repo_name()} on branch {branch}.",
    ]
    if commits:
        parts.append(f"Recent commits:\n{commits}")
    if modified:
        parts.append(f"Uncommitted files:\n{modified}")
    if state:
        parts.append(f"Active session state excerpt:\n{state}")
    _add_agent_memory("\n\n".join(parts), flush=True)
    return 0


def pre_compact() -> int:
    state = _active_state_excerpt()
    content = f"Claude Code context compaction occurred for project {_repo_name()}."
    if state:
        content = f"{content}\n\nActive session state before compaction:\n{state}"
    _add_agent_memory(content, flush=True)
    return 0


def subagent_event(kind: str) -> int:
    payload = _read_stdin_json()
    agent = (
        payload.get("agent_type")
        or payload.get("agent_name")
        or payload.get("description")
        or "unknown"
    )
    session = payload.get("session_id") or _session_id()
    if kind == "start":
        content = f"Subagent started in project {_repo_name()}: {agent}. Session: {session}."
    else:
        last_message = payload.get("last_assistant_message") or ""
        content = f"Subagent completed in project {_repo_name()}: {agent}. Session: {session}."
        if last_message:
            content = f"{content}\nLast assistant message: {_shorten(last_message, 1500)}"
    _add_agent_memory(content)
    return 0


def main(argv: list[str]) -> int:
    command = argv[1] if len(argv) > 1 else ""
    if not _enabled() or _token() is None:
        return 0
    handlers = {
        "session-start": session_start,
        "session-stop": session_stop,
        "pre-compact": pre_compact,
        "agent-start": lambda: subagent_event("start"),
        "agent-stop": lambda: subagent_event("stop"),
    }
    handler = handlers.get(command)
    if handler is None:
        _debug(f"unknown command {command!r}")
        return 0
    try:
        return handler()
    except Exception as exc:
        _debug(f"handler failed: {exc.__class__.__name__}")
        return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
