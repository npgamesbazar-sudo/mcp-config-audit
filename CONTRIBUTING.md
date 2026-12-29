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
   config; the same file runs in the browser demo.
2. Add a positive and a negative test in `test/audit.test.js`.
3. Update the rule table in `README.md`.
4. Regenerate the demo so it embeds the new logic: the demo in
   `docs/index.html` contains a copy of `lib/audit.js`. Keep them in sync.

## Guidelines

- Rules are heuristics. Prefer a clear false negative over a noisy false
  positive, and say in the finding message why the shape is risky.
- Every finding needs a concrete fix suggestion.
- No new runtime dependencies. Zero-dependency is a feature: people run this
  on configs that contain secrets, so the supply chain should be empty.
- Plain commit messages, no emoji.
