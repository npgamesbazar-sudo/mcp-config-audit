# Contributing

Thanks for helping make MCP configs safer to run.

## Setup

No dependencies to install. You need Node 18 or newer.

```sh
git clone https://github.com/npgamesbazar-sudo/mcp-config-audit.git
cd mcp-config-audit
npm test
```

## Adding or changing a rule

1. Add the check to `lib/audit.js`. Keep it a pure function of one server
   config; the same file runs in the browser demo. No Node-only APIs.
2. Never put a secret value in a finding message, evidence, or test output.
   Redact first. Tests should assert the fake secret does not appear.
3. Add a positive and a negative test in `test/audit.test.js`.
4. Update the rule table in `README.md`.
5. Sync the demo: `node scripts/sync-demo.js`. The demo in
   `docs/index.html` embeds a copy of `lib/audit.js`.
6. Run `npm test`, plus the safe and risky examples.

## Guidelines

- Rules are heuristics. Prefer a clear false negative over a noisy false
  positive, and say in the finding message why the shape is risky.
- Every finding needs a concrete fix suggestion and a location.
- No new runtime dependencies. Zero-dependency is a feature: people run this
  on configs that contain secrets, so the supply chain should be empty.
- No network calls, no telemetry, no reading files beyond the config and
  allowlist the user named.
- Plain commit messages, no emoji.
