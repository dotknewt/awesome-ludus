# Set up the Ludus MCP server and skills

Follow these steps, in order, to give an OpenCode session in this checkout
the `ludus-mcp` tools and the Ludus skills. Each step ends with a check;
move on only when the check passes.

The repository's `opencode.json` starts the server
`@badsectorlabs/ludus-mcp` and reads its two inputs from files outside the
checkout:

| File | Content | Used as |
| --- | --- | --- |
| `~/.secrets/ludus-url` | One line: `https://<ludus-host>:8080` | `LUDUS_URL` |
| `~/.secrets/ludus-mcp-key` | One line: the Ludus API key | `LUDUS_API_KEY` |

The human creates both files. You verify the key file by metadata only
(`stat`); its content stays out of your tools and out of the conversation.

## 1. Find out what is missing

- Server: your tool list has `list_ludus_operations`, `describe_ludus_operation`
  and `call_ludus_api`.
- Skills: your skill list has `range-config`, `ludus-cli`, `environment-guide`
  and a Ludus troubleshooting skill (`troubleshooting` upstream;
  `ludus-troubleshoot` is the same skill under a local name).

Both present: stop, nothing to do. Server present: go to step 5. Otherwise
continue.

## 2. Check the prerequisites

```bash
node --version
```

Done when it prints `v20` or later. Ask the human to install Node.js when it
does not. The Ludus server must be Ludus v2; the MCP server does not support
v1.

## 3. Have the human create the two files

Give the human these commands to run in their own terminal, with their own
values. The API key is the one they use with the Ludus CLI
([`ludus apikey`](https://docs.ludus.cloud/docs/using-ludus/mcp#setup)).

```bash
mkdir -p ~/.secrets && chmod 700 ~/.secrets
printf '%s\n' 'https://<ludus-host>:8080' > ~/.secrets/ludus-url
read -rs -p 'Ludus API key: ' k && printf '%s\n' "$k" > ~/.secrets/ludus-mcp-key; unset k
chmod 600 ~/.secrets/ludus-url ~/.secrets/ludus-mcp-key
```

Then check:

```bash
stat -c '%a %s %n' ~/.secrets/ludus-url ~/.secrets/ludus-mcp-key
grep -c -E '^https://[^/ ]+:[0-9]+/?$' ~/.secrets/ludus-url
```

Done when both files show mode `600` and a size above zero, and `grep`
prints `1`.

If the human wants either file somewhere else, change the matching
`{file:...}` path in `opencode.json` and keep that change out of commits.
For a path inside the checkout, also confirm `git check-ignore <path>`
prints the path before anything is written there.

## 4. Start the server

OpenCode reads `opencode.json` at startup, so ask the human to restart
OpenCode in this checkout. Then:

```bash
opencode mcp list
```

Done when `ludus-mcp` is listed as connected and a call to the read-only
operation `index` through `call_ludus_api` returns the Ludus version.

| Symptom | Cause | Fix |
| --- | --- | --- |
| `ludus-mcp` is listed as failed and the OpenCode log has `config file reference is missing or unreadable` | A missing file is read as an empty value | Step 3 |
| `call_ludus_api` returns 401 or 403 | Wrong or expired API key | The human rewrites the key file |
| Timeouts or connection refused | Wrong URL, or the Ludus host is not reachable from this machine | The human fixes the URL file or the network path (for example WireGuard) |

## 5. Install the skills

Skip this step when step 1 found the skills. Otherwise, from the checkout
root:

```bash
npx -y skills add https://gitlab.com/badsectorlabs/ludus-skills --agent opencode --skill '*' --yes --copy
```

This writes `.agents/skills/<name>/` for the four skills and
`skills-lock.json`; both are ignored by Git. Tell the human that installed
skills run with the agent's full permissions and are worth a read.

```bash
ls .agents/skills
git status --short
```

Done when the four skill directories are listed, `git status` shows nothing
new, and, after the human restarts OpenCode, the skills appear in your skill
list. Update them later with `npx -y skills update --project --yes`.

## Other clients

For Claude Code, Codex, Cursor and others, use the client-specific commands
in the [Ludus AI assistants documentation](https://docs.ludus.cloud/docs/using-ludus/mcp)
and pass the same two values.
