# Changelog

## 0.2.0

- New rules: command injection shapes, auth headers, risky network
  endpoints, supply chain pinning and registry redirects, tool permission
  overreach, prompt injection text, config schema validation, expired
  allowlist entries.
- Secret detection now covers env, headers, arguments, and URLs, with more
  known key shapes. Secret values are redacted in every output format.
- Findings carry a location and a stable fingerprint.
- CLI: multiple files, `--format text|json|sarif`, `--sarif`, `--fail-on`,
  `--allowlist` with expiry dates, `--version`, 5 MB input limit.
- Docker checks cover host namespaces, added capabilities, home mounts,
  and running as root. Filesystem checks cover credential directories.
- Demo synced from the same rule engine with `scripts/sync-demo.js`.

## 0.1.0

- First release: shell execution, broad filesystem, plaintext secrets,
  insecure transport, remote code, privileged Docker, env passthrough,
  unknown command location. Text and JSON output.
