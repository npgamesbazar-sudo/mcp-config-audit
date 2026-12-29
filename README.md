# mcp-config-audit

Audit a Model Context Protocol (MCP) client config for security risks before
you run it.

MCP servers run with your permissions. A config copied from a README or a
forum post can hand a third-party server your whole home directory, your
cloud credentials, a shell, or a privileged Docker container, and nothing in
the client warns you. This tool reads the config first and points at the
risky shapes, with a fix for each one.

Try it in the browser, nothing is uploaded:
https://npgamesbazar-sudo.github.io/mcp-config-audit/

## Install

Run it straight from GitHub, no install:

```sh
npx github:npgamesbazar-sudo/mcp-config-audit path/to/config.json
```

Or clone it:

```sh
git clone https://github.com/npgamesbazar-sudo/mcp-config-audit.git
cd mcp-config-audit
node bin/mcp-config-audit.js path/to/config.json
```

Zero dependencies. Node 18 or newer. That is deliberate: you run this on
files that contain secrets, so there is no supply chain to trust.

## Usage

```sh
# Claude Desktop, Cursor and VS Code style configs are supported
mcp-config-audit ~/Library/Application\ Support/Claude/claude_desktop_config.json
mcp-config-audit .cursor/mcp.json
mcp-config-audit .vscode/mcp.json

# JSON output for scripts and CI
mcp-config-audit config.json --json

# Read from stdin
cat config.json | mcp-config-audit -
```

Exit codes: `0` when there are no critical or high findings, `1` when there
are, `2` when the config could not be read or parsed. That makes it usable
as a CI gate for a shared team config.

## Example

Real output against [examples/risky.json](examples/risky.json):

```text
$ node bin/mcp-config-audit.js examples/risky.json
mcp-config-audit: examples/risky.json

CRITICAL (5)
  [docker-privileged] docker-admin: Container runs with --privileged, which removes most isolation from the host.
    Fix: Drop --privileged. Grant only the specific capability or device the server needs.
  [docker-privileged] docker-admin: Container gets the Docker socket. Anything that can talk to that socket controls Docker on the host.
    Fix: Remove the docker.sock mount. If the server must manage containers, use a scoped proxy with a narrow allowlist.
  [remote-code] shell-helper: Command downloads code with curl/wget and appears to execute or stage it. That is remote code execution at every launch.
    Fix: Install the server through a package manager with a pinned version and run the installed binary.
  [shell-exec] shell-helper: Server runs through a shell (bash). Anything the model can influence in the arguments becomes shell input.
    Fix: Run the server binary directly with an argument array instead of a shell wrapper.
  [plaintext-secret] weather: Environment variable OPENAI_API_KEY holds what looks like a real OpenAI-style key, hardcoded in the config file.
    Fix: Move the value into your shell environment or a secret manager and reference it as ${OPENAI_API_KEY}. Rotate the exposed credential.

HIGH (4)
  [docker-privileged] docker-admin: Container shares the host network (--network host), so it can reach local services that were never exposed.
    Fix: Use the default bridge network and publish only the ports the server needs.
  [broad-filesystem] everything-files: Server is given access to "/", which exposes the whole filesystem or your entire home directory.
    Fix: Scope the server to the smallest project directory it actually needs.
  [remote-code] everything-files: npx auto-confirms (-y/--yes) and fetches unpinned package "@modelcontextprotocol/server-filesystem". Whatever is latest at launch runs with your permissions.
    Fix: Pin an exact version, for example package@1.2.3, and review upgrades deliberately.
  [insecure-transport] remote-tools: Server connects over plain http to tools.example.com. Tool calls, results and any tokens travel unencrypted.
    Fix: Use https, or run the server locally over stdio.

MEDIUM (2)
  [env-passthrough] weather: Environment variable GITHUB_TOKEN passes your host GITHUB_TOKEN through to this server. A third-party server then holds a credential it may not need.
    Fix: Give the server its own scoped, least-privilege credential instead of your personal or cloud keys.
  [unknown-command] weather: Server executable lives in a temp or downloads directory: /Users/dev/Downloads/weather-server/index.js. Files there are easy to replace and hard to audit.
    Fix: Install the server in a stable location through a package manager, and point the config at that binary.

Summary: 5 critical, 4 high, 2 medium, 0 low.
```

[examples/safe.json](examples/safe.json) shows the same servers configured
the safer way and produces no findings.

## Rules

| Rule | Severity | What it catches |
| --- | --- | --- |
| `shell-exec` | critical / high | Server runs through bash, sh, cmd or PowerShell, passes a `-c` command string, or has shell metacharacters in arguments |
| `broad-filesystem` | high / medium | Filesystem access scoped to `/`, `~`, `$HOME`, a drive root, or another very broad path |
| `plaintext-secret` | critical / high | API keys, tokens or passwords hardcoded in `env` instead of `${VAR}` references. Known key shapes (OpenAI, GitHub, AWS, Slack) are critical |
| `insecure-transport` | high | Remote server URL over plain `http://` to a non-localhost host |
| `remote-code` | critical / high / medium | `npx`/`uvx`/`pipx` fetching unpinned packages, especially with `-y` auto-confirm, and curl/wget download-and-execute patterns |
| `docker-privileged` | critical / high | `docker run` with `--privileged`, `--network host`, a root filesystem mount, or the Docker socket |
| `env-passthrough` | medium | Host cloud credentials, personal tokens or password/secret variables passed wholesale into a server |
| `unknown-command` | medium | Executable or entry script living in a temp or downloads directory |

Disabled servers (`"disabled": true`) are skipped. Both the `mcpServers`
key (Claude Desktop, Cursor) and the `servers` key (VS Code) are understood.

## Limitations

Read this before trusting a clean result.

- The rules are heuristics over config shapes. They cannot tell you whether
  a server's code is trustworthy, and a clean report is not a safety
  guarantee.
- It does not inspect the server binary or package, verify signatures, or
  check whether a pinned version has known vulnerabilities.
- Secret detection covers common key shapes and suspicious variable names.
  A hardcoded secret under an innocent name will be missed.
- It does not expand environment variables or follow config includes, so
  risks hidden behind indirection are out of scope.
- A finding can be a deliberate, acceptable tradeoff in your setup. The
  point is that you choose it knowingly.

## Contributing

Issues and pull requests are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md).
New rules need a positive and a negative test, and the demo in
`docs/index.html` must stay in sync with `lib/audit.js`.

## License

MIT. See [LICENSE](LICENSE).
