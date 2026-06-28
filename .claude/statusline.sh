#!/usr/bin/env bash
# Claude Code Game Studios — Status Line
# Receives JSON on stdin, outputs a single-line status.
#
# Layout: short-cwd | PR#? | branch | model | effort | thinking | ctx% | hh:mm MM-dd-yyyy TZ

input=$(cat)

# --- Context cache for the cross-session ctx% resolver (ctx_percent.py trust-source #1) ---
# The harness lineage's sweep daemon reads ~/.cache/agent-statusline-context/claude/ to
# detect when THIS session crosses the handoff threshold. Because this repo overrides the
# global statusline, the global cache writer (~/.claude/statusline-command.sh) never runs
# for harness panes — so without this block the harness pane has NO cache entry and the
# resolver falls back to a flaky pane-text scrape that an orchestrator session poisons with
# its own ctx% chatter (root cause of the missed handoffs). Mirror the global writer here.
_cache_context_payload() {
  command -v jq >/dev/null 2>&1 || return 0
  local cache_root sid c cwd_key safe_pane tmp
  cache_root="${AGENT_STATUS_CONTEXT_CACHE:-${XDG_CACHE_HOME:-$HOME/.cache}/agent-statusline-context}/claude"
  mkdir -p "$cache_root" 2>/dev/null || return 0
  sid=$(printf '%s' "$input" | jq -r '.session_id // empty' 2>/dev/null)
  c=$(printf '%s' "$input" | jq -r '.workspace.current_dir // .cwd // empty' 2>/dev/null)
  _w() { tmp="$1.$$"; printf '%s' "$input" > "$tmp" 2>/dev/null && mv "$tmp" "$1" 2>/dev/null; }
  _w "$cache_root/latest.json"
  [ -n "$sid" ] && _w "$cache_root/session-${sid}.json"
  if [ -n "$c" ]; then
    cwd_key=$(printf '%s' "$c" | sha256sum | awk '{print substr($1,1,16)}')
    _w "$cache_root/cwd-${cwd_key}.json"
  fi
  if [ -n "${TMUX_PANE:-}" ]; then
    safe_pane=$(printf '%s' "$TMUX_PANE" | tr -c 'A-Za-z0-9_.=-' '_')
    _w "$cache_root/pane-${safe_pane}.json"
  fi
}
_cache_context_payload

# --- JSON parse helpers (jq with grep fallback) ---
_jq()    { command -v jq >/dev/null 2>&1 && echo "$input" | jq -r "$1" 2>/dev/null; }
_grep1() { echo "$input" | grep -oE "$1" | head -1 | sed 's/.*: *"\?//;s/"$//'; }

if command -v jq >/dev/null 2>&1; then
  cwd=$(_jq '.workspace.current_dir // .cwd // ""')
  model_name=$(_jq '.model.display_name // "?"')
  model_id=$(_jq '.model.id // ""')
  used_pct=$(_jq '.context_window.used_percentage // empty')
  # Schema confirmed via runtime capture: .effort.level (string), .thinking.enabled (bool)
  effort=$(_jq '.effort.level // .effort // ""')
  thinking=$(_jq '.thinking.enabled // .thinking // empty')
else
  cwd=$(_grep1 '"current_dir"\s*:\s*"[^"]*"')
  [ -z "$cwd" ] && cwd=$(_grep1 '"cwd"\s*:\s*"[^"]*"')
  model_name=$(_grep1 '"display_name"\s*:\s*"[^"]*"')
  model_id=$(_grep1 '"id"\s*:\s*"[^"]*"')
  used_pct=$(echo "$input" | grep -oE '"used_percentage"\s*:\s*[0-9]+' | head -1 | sed 's/.*: *//')
  effort=$(echo "$input" | grep -oE '"effort"[^}]*"level"\s*:\s*"[^"]*"' | head -1 | sed 's/.*"level"\s*:\s*"//;s/"$//')
  thinking=$(echo "$input" | grep -oE '"thinking"[^}]*"enabled"\s*:\s*(true|false)' | head -1 | sed 's/.*"enabled"\s*:\s*//')
fi

cwd=$(echo "$cwd" | sed 's|\\|/|g')
[ -z "$cwd" ] && cwd="$(pwd)"
[ -z "$model_name" ] && model_name="?"

# --- 1. Short cwd (last 2 path components) ---
short_cwd=$(basename "$(dirname "$cwd")")/$(basename "$cwd")
[ "$short_cwd" = "//" ] && short_cwd="/"

# --- 2. Linked PR# (cached 60s — gh call is too slow per render) ---
pr_seg=""
branch=""
if [ -d "$cwd/.git" ] || git -C "$cwd" rev-parse --git-dir >/dev/null 2>&1; then
  branch=$(git -C "$cwd" branch --show-current 2>/dev/null)
  if [ -n "$branch" ] && command -v gh >/dev/null 2>&1; then
    cache_dir="${XDG_CACHE_HOME:-$HOME/.cache}/ccgs-statusline"
    mkdir -p "$cache_dir" 2>/dev/null
    cache_file="$cache_dir/pr-$(echo "$cwd$branch" | md5sum | cut -d' ' -f1)"
    if [ -f "$cache_file" ] && [ "$(( $(date +%s) - $(stat -c %Y "$cache_file" 2>/dev/null || echo 0) ))" -lt 60 ]; then
      pr_num=$(cat "$cache_file")
    else
      pr_num=$(timeout 2 gh pr view --json number --jq .number 2>/dev/null)
      printf '%s' "$pr_num" > "$cache_file"
    fi
    [ -n "$pr_num" ] && pr_seg="#$pr_num"
  fi
fi

# --- 3. Branch (handled above; default if empty) ---
[ -z "$branch" ] && branch="-"

# --- 4. Short model display name ---
# "Claude Opus 4.7 (1M context)" -> "Opus 4.7 1M"
# Strip "Claude " prefix, condense "(1M context)" -> "1M"
short_model=$(echo "$model_name" \
  | sed -E 's/^Claude //; s/ \(([0-9]+[KM])[^)]*\)/ \1/; s/ +/ /g; s/ $//')
[ -z "$short_model" ] && short_model="?"

# --- 5. Short reasoning effort ---
# Env-var fallback if JSON didn't expose effort/thinking
[ -z "$effort" ] && effort="${CLAUDE_REASONING_EFFORT:-${CLAUDE_CODE_REASONING_EFFORT:-${REASONING_EFFORT:-${CLAUDE_EFFORT:-}}}}"
[ -z "$thinking" ] && thinking="${CLAUDE_THINKING:-${CLAUDE_CODE_THINKING:-${THINKING:-}}}"

case "$(echo "$effort" | tr '[:upper:]' '[:lower:]')" in
  low)    short_effort="L"   ;;
  medium|med) short_effort="M" ;;
  high)   short_effort="H"   ;;
  xhigh|x-high|extra_high) short_effort="XH" ;;
  max)    short_effort="MAX" ;;
  "")     short_effort="-"   ;;
  *)      short_effort=$(echo "$effort" | cut -c1 | tr '[:lower:]' '[:upper:]') ;;
esac

# --- 6. Thinking on/off ---
case "$(echo "$thinking" | tr '[:upper:]' '[:lower:]')" in
  true|on|enabled|1)   short_thinking="T+" ;;
  false|off|disabled|0) short_thinking="T-" ;;
  *) short_thinking="T?" ;;
esac

# --- 7. Context usage ---
if [ -n "$used_pct" ]; then
  ctx="ctx:${used_pct}%"
else
  ctx="ctx:--%"
fi

# --- 8. Time (PST/PDT, auto-handles DST via TZ) ---
when=$(TZ='America/Los_Angeles' date '+%H:%M %m-%d-%Y %Z')

# --- Assemble (skip empty PR segment) ---
out="${short_cwd}"
[ -n "$pr_seg" ] && out="${out} | ${pr_seg}"
out="${out} | ${branch} | ${short_model} | ${short_effort} | ${short_thinking} | ${ctx} | ${when}"
printf "%s" "$out"
