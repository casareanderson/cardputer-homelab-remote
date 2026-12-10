#!/bin/sh
# SPDX-FileCopyrightText: 2026 casareanderson
# SPDX-License-Identifier: MIT
#
# Agent Chat: runs as the SSH ForceCommand of LabLink's "Agent Chat" account.
# Shows the AI command-line tools installed for this account and runs the one
# you pick. Only numbers are read from the keyboard; nothing typed is run.
# Each tool signs in on its own the first time (usually a link and a code to
# open on your phone). Install: see docs/AGENT-CHAT.md.
#
# Add your own tools, one per line, in ~/.agent-chat as:   Label=command args
# Ollama on another machine: set OLLAMA_HOST in ~/.agent-chat.env
# (for example OLLAMA_HOST=http://192.0.2.30:11434).
# Only some tools: set AGENT_CHAT_ONLY in ~/.agent-chat.env to the commands to
# list, space-separated (for example AGENT_CHAT_ONLY="ollama" or "ollama claude").
# Everything else installed on the PATH is then left out.

PATH="$HOME/.local/bin:$HOME/.npm-global/bin:$HOME/.bun/bin:$HOME/.cargo/bin:/usr/local/bin:/opt/homebrew/bin:/usr/bin:/bin"
export PATH
# Exported (set -a), so the tools see OLLAMA_HOST and the like.
if [ -f "$HOME/.agent-chat.env" ]; then
    set -a
    # shellcheck source=/dev/null  # the owner's file, read at run time
    . "$HOME/.agent-chat.env"
    set +a
fi
WORK="${AGENT_CHAT_DIR:-$HOME/work}"
mkdir -p "$WORK" && cd "$WORK" || exit 1

# Ctrl-C stops the running tool and comes back here (a handler, not an
# ignore, so the tools still receive it).
trap ':' INT

# AGENT_CHAT_ONLY (space-separated commands): when set, list only those.
only() {
    [ -n "${AGENT_CHAT_ONLY:-}" ] || return 0
    case " $AGENT_CHAT_ONLY " in *" $1 "*) return 0 ;; esac
    return 1
}

# Label|command (first word must be installed to be shown)
KNOWN='Claude Code|claude
OpenCode|opencode
Gemini CLI|gemini
Codex CLI|codex
Grok CLI|grok
GitHub Copilot CLI|copilot
Qwen Code|qwen
Cursor Agent|cursor-agent
Crush|crush
Aider|aider
llm chat|llm chat'

list_tools() {
    printf '%s\n' "$KNOWN" | while IFS='|' read -r label cmd; do
        only "${cmd%% *}" && command -v "${cmd%% *}" >/dev/null 2>&1 && printf '%s|%s\n' "$label" "$cmd"
    done
    if [ -f "$HOME/.agent-chat" ]; then
        grep -v '^[[:space:]]*#' "$HOME/.agent-chat" | grep '=' | while IFS='=' read -r label cmd; do
            only "${cmd%% *}" && command -v "${cmd%% *}" >/dev/null 2>&1 && printf '%s|%s\n' "$label" "$cmd"
        done
    fi
}

pick_ollama_model() {
    models=$(ollama list 2>/dev/null | awk 'NR > 1 { print $1 }')
    if [ -z "$models" ]; then
        printf 'No Ollama models. On the server run:\n  ollama pull llama3.2\n'
        printf 'Enter to go back '; read -r _; return 1
    fi
    printf '\nOLLAMA MODELS\n'
    printf '%s\n' "$models" | awk '{ printf "%2d  %s\n", NR, $0 }'
    printf ' q  back\n> '
    read -r n || return 1
    case "$n" in ''|*[!0-9]*) return 1 ;; esac
    model=$(printf '%s\n' "$models" | sed -n "${n}p")
    [ -n "$model" ] || return 1
    clear
    printf 'Ollama: %s   (/bye or Ctrl-D to leave)\n' "$model"
    ollama run "$model"
}

while :; do
    clear
    tools=$(list_tools)
    only ollama && command -v ollama >/dev/null 2>&1 && has_ollama=1 || has_ollama=
    printf 'AGENT CHAT\n'
    i=0
    if [ -n "$has_ollama" ]; then i=1; printf ' 1  Ollama (local)\n'; fi
    printf '%s\n' "$tools" | while IFS='|' read -r label cmd; do
        [ -n "$label" ] || continue
        i=$((i + 1)); printf '%2d  %s\n' "$i" "$label"
    done
    count=$( { [ -n "$has_ollama" ] && echo o; printf '%s\n' "$tools" | grep -c '|' ; } | awk '/^o$/ { n++; next } { n += $1 } END { print n + 0 }')
    if [ "$count" -eq 0 ]; then
        printf '\nNo AI tools installed for this account.\nSee docs/AGENT-CHAT.md.\n'
    fi
    printf ' q  quit\n> '
    read -r choice || exit 0
    case "$choice" in
        q|Q) exit 0 ;;
        ''|*[!0-9]*) continue ;;
    esac
    n=$choice
    if [ -n "$has_ollama" ]; then
        if [ "$n" -eq 1 ]; then pick_ollama_model; continue; fi
        n=$((n - 1))
    fi
    line=$(printf '%s\n' "$tools" | sed -n "${n}p")
    [ -n "$line" ] || continue
    label=${line%%|*}; cmd=${line#*|}
    clear
    printf '%s   (Ctrl-C or its own quit to leave)\n' "$label"
    # cmd comes from the list above or the owner's ~/.agent-chat, never from input.
    sh -c "$cmd"
    printf '\nEnter for the menu '; read -r _ || exit 0
done
