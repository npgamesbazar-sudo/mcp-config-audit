# mcp-config-audit - MCP security audit and config scanner

[![CI](https://github.com/npgamesbazar-sudo/mcp-config-audit/actions/workflows/ci.yml/badge.svg)](https://github.com/npgamesbazar-sudo/mcp-config-audit/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Node](https://img.shields.io/badge/node-%3E%3D18-brightgreen.svg)](package.json)

Audit a Model Context Protocol (MCP) client config for security risks before
you run it. Works with Claude Desktop, Cursor, and VS Code style configs
(`mcpServers` or `servers`).

MCP servers run with your permissions. A config copied from a README, a forum
post, or a chat answer can hand a third-party server your whole home
directory, your cloud credentials, a shell, or a privileged Docker container,
and nothing in the client warns you. This scanner reads the config first and
points at the risky shapes, with a fix for each one. Secret values are
redacted in every output format, so reports are safe to paste into an issue
or a CI log.

Try it in the browser, nothing is uploaded:
https://npgamesbazar-sudo.github.io/mcp-config-audit/

![Browser demo auditing the risky example config: 5 critical, 4 high and 3 medium findings, each with a fix](docs/demo.png)

## Quick start

One line, no install:

```sh
npx github:npgamesbazar-sudo/mcp-config-audit path/to/config.json
```

Or clone it:

```sh
git clone https://github.com/npgamesbazar-sudo/mcp-config-audit.git
cd mcp-config-audit
node bin/mcp-config-audit.js path/to/config.json
```

Zero runtime dependencies. Node 18 or newer. That is deliberate: you run
this on files that contain secrets, so there is no supply chain to trust.

## Usage

```sh
# Claude Desktop, Cursor and VS Code configs
mcp-config-audit ~/Library/Application\ Support/Claude/claude_desktop_config.json
mcp-config-audit .cursor/mcp.json
mcp-config-audit .vscode/mcp.json

# Several files at once
mcp-config-audit .cursor/mcp.json .vscode/mcp.json

# JSON for scripts, SARIF for GitHub code scanning and other tools
mcp-config-audit config.json --json
mcp-config-audit config.json --format sarif > results.sarif

# Read from stdin
cat config.json | mcp-config-audit -

# Fail CI on medium findings too, or never fail (report only)
mcp-config-audit config.json --fail-on medium
mcp-config-audit config.json --fail-on never

# Reviewed exceptions, with an expiry date
mcp-config-audit config.json --allowlist allowlist.json
```

Exit codes: `0` when nothing is at or above `--fail-on` (default `high`),
`1` when something is, `2` for usage errors or a config or allowlist that
could not be read or parsed. That makes it usable as a CI gate for a shared
team config.

### Allowlist

An allowlist entry suppresses a finding only while it is unexpired. Entries
without an expiry date do not suppress anything, and expired entries produce
their own finding so exceptions get reviewed instead of forgotten.

```json
[
  {
    "rule": "insecure-transport",
    "server": "internal-tools",
    "fingerprint": "363321f4",
    "expires": "2027-01-31",
    "reason": "Internal-only service, https migration tracked in issue 12"
  }
]
```

`server`, `fingerprint`, and `location` are optional filters. Prefer the
fingerprint from the report so the exception covers one finding, not a whole
rule. See [examples/allowlist.json](examples/allowlist.json).

### Use in GitHub Actions

Copy this workflow to audit a shared team config on every push and pull
request, and upload the findings to GitHub code scanning as SARIF. Change
`.cursor/mcp.json` to your config path (`.vscode/mcp.json` works too). The
audit step fails the job when it finds anything at or above `--fail-on`
(default `high`); the upload step still runs so the findings land in the
Security tab. Uploading SARIF needs the `security-events: write`
permission, and code scanning must be available for the repository (public
repositories, or private ones with GitHub Advanced Security).

```yaml
name: MCP config audit
on: [push, pull_request]
permissions:
  contents: read
  security-events: write
jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with:
          node-version: 20
      - name: Audit MCP config
        run: npx --yes github:npgamesbazar-sudo/mcp-config-audit .cursor/mcp.json --format sarif > results.sarif
      - name: Upload SARIF to code scanning
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: results.sarif
```

## Example

Real output against [examples/risky.json](examples/risky.json), trimmed:

```text
$ node bin/mcp-config-audit.js examples/risky.json
mcp-config-audit: examples/risky.json

CRITICAL (5)
  [docker-privileged] docker-admin: Container gets the Docker socket. Anything that can talk to that socket controls Docker on the host.
    At: mcpServers.docker-admin.args  fingerprint: b7d58288
    Fix: Remove the docker.sock mount. If the server must manage containers, use a scoped proxy with a narrow allowlist.
  [shell-exec] shell-helper: Server runs through a shell (bash). Anything the model can influence in the arguments becomes shell input.
    At: mcpServers.shell-helper.command  fingerprint: dfe97dc7
    Fix: Run the server binary directly with an argument array instead of a shell wrapper.
  [plaintext-secret] weather: env OPENAI_API_KEY holds what looks like a real OpenAI-style key, hardcoded in the config file. Value redacted.
    At: mcpServers.weather.env.OPENAI_API_KEY  fingerprint: 496661d7
    Fix: Move the value into your shell environment or a secret manager and reference it as ${OPENAI_API_KEY}. Rotate the exposed credential.

HIGH (4)
  [broad-filesystem] everything-files: Server is given access to "/", which exposes the whole filesystem or your entire home directory.
  [remote-code] everything-files: npx auto-confirms (-y/--yes) and fetches unpinned package "@modelcontextprotocol/server-filesystem".
  [insecure-transport] remote-tools: Server connects over plain http to tools.example.com.

Summary: 5 critical, 4 high, 3 medium, 0 low.
```

[examples/safe.json](examples/safe.json) shows the same servers configured
the safer way and produces no findings.

## What it checks

| Rule | Severity | What it catches |
| --- | --- | --- |
| `shell-exec` | critical / high | bash, sh, cmd or PowerShell wrappers, shell `-c` strings, inline interpreter code (`python -c`, `node -e`), shell metacharacters in arguments |
| `command-injection` | critical / high / medium | `sudo` launches, a whole command line in the `command` field, variable expansion mixed into arguments |
| `plaintext-secret` | critical / high | Hardcoded keys and tokens in `env`, `headers`, arguments, and URLs. Known shapes include OpenAI, Anthropic, GitHub, AWS, Slack, Google, Stripe, npm, PyPI, JWTs, and private keys. Values are always redacted |
| `auth-header` | high / low | Hardcoded Authorization, Cookie, or API key headers |
| `insecure-transport` | critical / high | Plain `http` or `ws` to a non-local host, worse when auth headers ride along, and non-MCP URL schemes |
| `network-endpoint` | critical / medium | Cloud metadata addresses, private network targets, wildcard addresses, punycode lookalike hosts |
| `broad-filesystem` | high / medium | `/`, `~`, `$HOME`, a home directory root, a drive root, credential locations like `.ssh` and `.aws`, system paths |
| `remote-code` | critical / high / medium | `npx`, `uvx`, `pipx`, `bunx`, `pnpm dlx` fetching unpinned or range-pinned packages, `-y` auto-confirm, curl/wget download-and-execute |
| `supply-chain` | high / medium | Git or URL package sources, registry and index redirects, direct tarball downloads, global installs at launch, unpinned Docker images |
| `docker-privileged` | critical / high / medium | `--privileged`, host network or namespaces, broad `--cap-add`, root or home mounts, the Docker socket, running as root |
| `env-passthrough` | critical / high / medium | Host cloud credentials and personal tokens passed through, loader hijack variables like `LD_PRELOAD` and `NODE_OPTIONS`, whole `.env` files |
| `tool-permission` | high / medium | Wildcard tool grants, auto-approved write, delete, exec, send or payment tools, explicit non-read-only mode |
| `prompt-injection` | high / medium | Description or instruction text that overrides the model, asks for secrets, hides actions, uses hidden Unicode, or carries encoded blobs |
| `config-schema` | high / medium / low | Wrong field types, string argument lists, unknown transports, unknown fields, missing command and URL |
| `unknown-command` | medium | Executable in a temp or downloads directory, or a relative command path |
| `allowlist-expired` | medium | Allowlist entries that expired or never had an expiry date |

Disabled servers (`"disabled": true`) are skipped. Every finding carries a
location such as `mcpServers.weather.env.OPENAI_API_KEY` and a stable
fingerprint you can put in an allowlist.

## Real world use cases

- You copied an MCP config from a blog post and want a second pair of eyes
  before Claude Desktop or Cursor runs it with your permissions.
- Your team shares `.cursor/mcp.json` or `.vscode/mcp.json` in a repo, and
  you want CI to fail when someone adds a shell wrapper, a hardcoded token,
  or an unpinned `npx -y` server.
- You review a pull request that adds a new MCP server and want the risky
  parts listed with fixes, in text, JSON, or SARIF for code scanning.
- You keep a reviewed exception, like an internal http service, and want it
  to expire and come back for review instead of being suppressed forever.
- You want to paste a report into an issue or chat without leaking the
  secrets the report is about. Output is redacted by design.

## How this compares

Honest limits included. This tool audits the config file only.

| Approach | What it covers | What it does not cover |
| --- | --- | --- |
| mcp-config-audit (this tool) | Config shapes: commands, args, env, headers, URLs, Docker flags, package pinning, tool permissions, description text. Zero dependencies, runs offline, redacted output, SARIF | The server code itself, package vulnerabilities, runtime behavior |
| Reading the config yourself | Everything, if you know what to look for | Easy to miss a socket mount, a loader variable, or an unpinned package at a glance |
| Package scanners and `npm audit` style tools | Known vulnerabilities in installed packages | Whether the config hands the server your home directory or a shell |
| Sandboxing the server | Limits damage if a server misbehaves | Does not tell you the config was risky, and needs setup per server |
| Doing nothing | No effort | A copied config runs with your permissions on first launch |

Use this before launch, package scanning for dependencies, and a sandbox for
servers you do not fully trust. They answer different questions.

## FAQ

**Does it upload my config anywhere?**
No. The CLI reads local files or stdin. The browser demo runs the same rule
engine locally in the page. There are no network calls and no dependencies.

**Will the report leak my secrets?**
Findings never include secret values. Messages, evidence, JSON, and SARIF are
redacted, and fingerprints are hashes of rule metadata, not of secret
values. Still, treat a config with a hardcoded secret as exposed and rotate
the credential.

**A finding is intentional in my setup. How do I silence it?**
Add an allowlist entry with the rule, the fingerprint from the report, a
reason, and a near expiry date. When it expires, the finding comes back for
review.

**Why is `npx -y some-server` flagged?**
Because every launch fetches whatever version is latest and runs it with
your permissions. Pin an exact version, for example `some-server@1.2.3`,
and upgrade on purpose.

**Does a clean report mean the server is safe?**
No. It means none of the known risky config shapes were present. The server
code can still be malicious or buggy. Check the source, pin versions, and
scope credentials and directories.

**Which clients are supported?**
Any client using the common JSON shape: Claude Desktop and Cursor
(`mcpServers`), VS Code (`servers`), and similar tools.

## Limitations

Read this before trusting a clean result.

- The rules are heuristics over config shapes. They cannot tell you whether
  a server's code is trustworthy, and a clean report is not a safety
  guarantee.
- It does not inspect the server binary or package, verify signatures, or
  check whether a pinned version has known vulnerabilities.
- Secret detection covers common key shapes and suspicious names. A
  hardcoded secret under an innocent name with an unusual shape will be
  missed.
- It does not expand environment variables or follow config includes, so
  risks hidden behind indirection are out of scope.
- A finding can be a deliberate, acceptable tradeoff in your setup. The
  point is that you choose it knowingly.

## Contributing

Issues and pull requests are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md).
New rules need a positive and a negative test, and the demo in
`docs/index.html` must stay in sync with `lib/audit.js`
(`node scripts/sync-demo.js`).

## License

MIT. See [LICENSE](LICENSE).
