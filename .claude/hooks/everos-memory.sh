#!/bin/bash
# Optional EverOS bridge for Claude Code hooks.
# Reads EVEROS_API_KEY from the environment and fails open.

if ! command -v python3 >/dev/null 2>&1; then
    exit 0
fi

python3 .claude/hooks/everos-memory.py "$@" || true
exit 0
