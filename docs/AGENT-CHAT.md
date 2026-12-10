# Agent Chat: AI command-line tools from LabLink

**Agent Chat** (main menu, or `C`) opens an SSH session to a dedicated account
on your server. That account can't give you a shell: its only command is a
small menu of the AI tools installed for it, for example Ollama, Claude Code,
OpenCode, Gemini CLI, Codex CLI, Grok CLI, GitHub Copilot CLI or Aider. Pick
one and chat in the LabLink terminal; quit and you're back at the menu.

No AI code or API key is on the Cardputer. It uses the same SSH security as
the terminal: the pinned host key, and a key or a passkey-approved
certificate.

## Setting up the server
Run these as an administrator on the server LabLink's terminal connects to.

1. **A dedicated, unprivileged account** (no sudo, no password):
   ```sh
   sudo useradd -m -s /bin/sh agent-chat
   sudo passwd -l agent-chat
   ```
2. **The menu script:**
   ```sh
   sudo install -m 755 examples/agent-chat.sh /usr/local/bin/agent-chat
   ```
3. **Lock the account to the menu** in `/etc/ssh/sshd_config` (at the end):
   ```
   Match User agent-chat
       ForceCommand /usr/local/bin/agent-chat
       PasswordAuthentication no
       KbdInteractiveAuthentication no
       AllowTcpForwarding no
       AllowAgentForwarding no
       X11Forwarding no
       PermitTunnel no
   ```
   If your sshd configuration has `AllowUsers` or `AllowGroups`, add the
   account there too. Check with `sudo sshd -t`, then reload sshd. Keep a second session open
   while you test.
4. **Let LabLink log in:**
   - with the passkey gate: allow the terminal certificate's principal for
     this account (for example a line `lablink-terminal` in its
     `AuthorizedPrincipalsFile`);
   - or with a key: add the terminal public key to
     `~agent-chat/.ssh/authorized_keys` as
     `restrict,pty ssh-ed25519 AAAA... lablink-agent-chat`.
5. **Install the tools for that account** (as `agent-chat`), the ones you want,
   for example `ollama`, `claude`, `opencode`, `gemini`, `codex`, `grok`,
   `copilot`, `aider`. Only installed tools appear in the menu. Each signs in
   the first time you open it, usually with a link and a code you open on your
   phone.
6. On the Cardputer: Settings → Connections → **Agent user** (default
   `agent-chat`).

## Ollama
- If Ollama runs on the same server, nothing else is needed; the menu lists
  your local models (`ollama pull llama3.2` to get one).
- If it runs on another machine, put `OLLAMA_HOST=http://<address>:11434` in
  `~agent-chat/.agent-chat.env`. Ollama has no login of its own, so allow its
  port only from the server, not from the Cardputer or the rest of the network.

## Showing only some tools
The menu lists every known tool it finds on the PATH, including ones installed
system-wide for other users. To list only the ones you choose, set
`AGENT_CHAT_ONLY` in `~agent-chat/.agent-chat.env` to their commands,
space-separated:

```sh
AGENT_CHAT_ONLY="ollama"            # Ollama only
AGENT_CHAT_ONLY="ollama claude"     # Ollama and Claude Code
```

It also applies to your own entries in `~agent-chat/.agent-chat` (matched by
the first word of the command). This tidies the menu; it is not a security
boundary: anything the account runs could edit its own files. Keep the account
unprivileged either way.

## Adding other tools
Add lines to `~agent-chat/.agent-chat` as `Label=command args`, for example
`Local Llama=llama-cli -m /models/model.gguf -cnv`. A tool appears only if its
command is installed.

## Security notes
- **Ollama and `llm` only chat. Claude Code, OpenCode, Codex, Gemini and
  similar are agents:** they can read files and run commands as the
  `agent-chat` account. Keep that account unprivileged, give it its own
  working folder (`~/work`), and don't give it keys or credentials to
  anything else.
- Sign-ins and API keys for the tools stay in that account's home on the
  server, never on the Cardputer.
- The menu reads only numbers from the keyboard; typed text is never run as a
  command.
- The screen is about 40 columns wide: Ollama reads well; the larger agents
  work but feel cramped (Fn+F switches to a smaller font).
