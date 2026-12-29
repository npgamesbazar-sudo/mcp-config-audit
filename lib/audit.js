'use strict';

/*
 * mcp-config-audit rule engine.
 *
 * Works in Node (module.exports) and in the browser (window.McpConfigAudit),
 * so the CLI and the static demo run exactly the same checks.
 *
 * The rules are heuristics over a config file. They flag shapes that are
 * commonly dangerous in MCP client configs; they cannot tell you whether a
 * given server is trustworthy. Read every finding in context.
 */

const SEVERITY_ORDER = ['critical', 'high', 'medium', 'low'];

const SHELLS = new Set([
  'bash', 'sh', 'zsh', 'fish', 'dash', 'ksh',
  'cmd', 'cmd.exe', 'powershell', 'powershell.exe', 'pwsh', 'pwsh.exe',
]);

const SECRET_KEY_PATTERN = /(api[_-]?key|access[_-]?key|secret|token|password|passwd|credential|auth)/i;

const KNOWN_SECRET_VALUE_PATTERNS = [
  { name: 'OpenAI-style key', pattern: /^sk-[A-Za-z0-9_-]{16,}$/ },
  { name: 'GitHub token', pattern: /^(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}$/ },
  { name: 'GitHub fine-grained token', pattern: /^github_pat_[A-Za-z0-9_]{20,}$/ },
  { name: 'AWS access key id', pattern: /^AKIA[0-9A-Z]{16}$/ },
  { name: 'Slack token', pattern: /^xox[baprs]-[A-Za-z0-9-]{10,}$/ },
  { name: 'bearer token', pattern: /^Bearer\s+\S{16,}$/i },
];

const PLACEHOLDER_PATTERN = /^(your[-_ ]|example|changeme|placeholder|xxx+|<[^>]+>|\*+|todo|replace[-_ ]?me)/i;

const SENSITIVE_PASSTHROUGH_PATTERN =
  /^(AWS_|GCP_|GOOGLE_APPLICATION_CREDENTIALS|AZURE_|GITHUB_TOKEN|GH_TOKEN|SSH_AUTH_SOCK|DOCKER_HOST|KUBECONFIG)/i;

function basename(command) {
  const parts = String(command).split(/[\\/]/);
  return parts[parts.length - 1].toLowerCase();
}

function asStringArray(value) {
  if (!Array.isArray(value)) return [];
  return value.map((item) => String(item));
}

function isVariableReference(value) {
  return /^\$\{[^}]+\}$/.test(value) || /^\$[A-Za-z_][A-Za-z0-9_]*$/.test(value);
}

function referencedVariable(value) {
  const match = value.match(/^\$\{([^}:]+)(?::-[^}]*)?\}$/) || value.match(/^\$([A-Za-z_][A-Za-z0-9_]*)$/);
  return match ? match[1] : null;
}

function finding(severity, server, rule, message, fix) {
  return { severity, server, rule, message, fix };
}

/* Rule 1: shell-exec */
function checkShellExec(server, config, findings) {
  const command = config.command ? String(config.command) : '';
  const args = asStringArray(config.args);

  if (command && SHELLS.has(basename(command))) {
    findings.push(finding(
      'critical', server, 'shell-exec',
      `Server runs through a shell (${command}). Anything the model can influence in the arguments becomes shell input.`,
      'Run the server binary directly with an argument array instead of a shell wrapper.',
    ));
    return;
  }

  const shellFlagIndex = args.findIndex((arg) => arg === '-c' || arg === '/c' || arg === '-Command');
  if (shellFlagIndex !== -1 && args[shellFlagIndex + 1]) {
    findings.push(finding(
      'critical', server, 'shell-exec',
      `Arguments pass a command string to a shell (${args[shellFlagIndex]} ...). This is arbitrary command execution by design.`,
      'Replace the shell command string with a direct executable and separate arguments.',
    ));
    return;
  }

  const metachar = args.find((arg) => /(\|\||&&|;|`|\$\(|\||\n)/.test(arg));
  if (metachar) {
    findings.push(finding(
      'high', server, 'shell-exec',
      `Argument contains shell metacharacters: ${JSON.stringify(metachar)}. If any part of this reaches a shell, it can chain extra commands.`,
      'Remove shell syntax from arguments. Pass plain values, one argument each.',
    ));
  }
}

/* Rule 2: broad-filesystem */
function checkBroadFilesystem(server, config, findings) {
  const args = asStringArray(config.args);
  for (const arg of args) {
    if (arg === '/' || arg === '~' || arg === '$HOME' || arg === '${HOME}' || /^[A-Za-z]:\\?$/.test(arg)) {
      findings.push(finding(
        'high', server, 'broad-filesystem',
        `Server is given access to "${arg}", which exposes the whole filesystem or your entire home directory.`,
        'Scope the server to the smallest project directory it actually needs.',
      ));
    } else if (arg === '/Users' || arg === '/home' || arg === '*' || arg === '..') {
      findings.push(finding(
        'medium', server, 'broad-filesystem',
        `Server is given a very broad path: "${arg}".`,
        'Scope the server to a specific project directory instead.',
      ));
    }
  }
}

/* Rule 3: plaintext-secret */
function checkPlaintextSecret(server, config, findings) {
  const env = config.env && typeof config.env === 'object' ? config.env : {};
  for (const [key, rawValue] of Object.entries(env)) {
    const value = String(rawValue);
    if (isVariableReference(value) || PLACEHOLDER_PATTERN.test(value)) continue;

    const known = KNOWN_SECRET_VALUE_PATTERNS.find((entry) => entry.pattern.test(value));
    if (known) {
      findings.push(finding(
        'critical', server, 'plaintext-secret',
        `Environment variable ${key} holds what looks like a real ${known.name}, hardcoded in the config file.`,
        `Move the value into your shell environment or a secret manager and reference it as \${${key}}. Rotate the exposed credential.`,
      ));
    } else if (SECRET_KEY_PATTERN.test(key) && value.length >= 8) {
      findings.push(finding(
        'high', server, 'plaintext-secret',
        `Environment variable ${key} looks like a hardcoded secret. Config files get copied, committed and shared.`,
        `Reference it from the environment instead: "\${${key}}", and keep the real value out of the file.`,
      ));
    }
  }
}

/* Rule 4: insecure-transport */
function checkInsecureTransport(server, config, findings) {
  const url = config.url ? String(config.url) : '';
  if (!url) return;
  let parsed;
  try {
    parsed = new URL(url);
  } catch {
    findings.push(finding(
      'low', server, 'insecure-transport',
      `Server URL does not parse: ${JSON.stringify(url)}.`,
      'Fix the URL so the client connects where you expect.',
    ));
    return;
  }
  const host = parsed.hostname.toLowerCase();
  const isLocal = host === 'localhost' || host === '127.0.0.1' || host === '::1' || host.endsWith('.local');
  if (parsed.protocol === 'http:' && !isLocal) {
    findings.push(finding(
      'high', server, 'insecure-transport',
      `Server connects over plain http to ${host}. Tool calls, results and any tokens travel unencrypted.`,
      'Use https, or run the server locally over stdio.',
    ));
  }
}

/* Rule 5: remote-code */
function isPinnedPackage(spec) {
  // name@1.2.3 or @scope/name@1.2.3 counts as pinned; name@latest does not.
  const at = spec.lastIndexOf('@');
  if (at <= 0) return false;
  const version = spec.slice(at + 1);
  return version !== '' && version !== 'latest' && version !== '*';
}

function checkRemoteCode(server, config, findings) {
  const command = config.command ? basename(config.command) : '';
  const args = asStringArray(config.args);
  const runners = new Set(['npx', 'uvx', 'pipx', 'bunx']);

  if (runners.has(command)) {
    const autoConfirm = args.includes('-y') || args.includes('--yes');
    const packageSpec = args.find((arg) => !arg.startsWith('-'));
    if (packageSpec && !isPinnedPackage(packageSpec)) {
      findings.push(finding(
        autoConfirm ? 'high' : 'medium', server, 'remote-code',
        autoConfirm
          ? `${command} auto-confirms (-y/--yes) and fetches unpinned package "${packageSpec}". Whatever is latest at launch runs with your permissions.`
          : `${command} fetches unpinned package "${packageSpec}" at launch. The code that runs can change without you noticing.`,
        'Pin an exact version, for example package@1.2.3, and review upgrades deliberately.',
      ));
    }
  }

  const joined = [command, ...args].join(' ');
  if (/\b(curl|wget)\b/.test(joined) && /(\||\bsh\b|\bbash\b|-o\s|\/tmp\/)/.test(joined)) {
    findings.push(finding(
      'critical', server, 'remote-code',
      'Command downloads code with curl/wget and appears to execute or stage it. That is remote code execution at every launch.',
      'Install the server through a package manager with a pinned version and run the installed binary.',
    ));
  }
}

/* Rule 6: docker-privileged */
function checkDockerPrivileged(server, config, findings) {
  const command = config.command ? basename(config.command) : '';
  const args = asStringArray(config.args);
  if (command !== 'docker' && !args.some((arg) => arg.includes('docker.sock'))) return;

  if (args.includes('--privileged')) {
    findings.push(finding(
      'critical', server, 'docker-privileged',
      'Container runs with --privileged, which removes most isolation from the host.',
      'Drop --privileged. Grant only the specific capability or device the server needs.',
    ));
  }
  if (args.includes('--network=host') || args.some((arg, i) => arg === '--network' && args[i + 1] === 'host')) {
    findings.push(finding(
      'high', server, 'docker-privileged',
      'Container shares the host network (--network host), so it can reach local services that were never exposed.',
      'Use the default bridge network and publish only the ports the server needs.',
    ));
  }
  const rootMount = args.find((arg) =>
    arg === '/:/' || arg.startsWith('/:/') || arg.includes('source=/,') || arg.includes('source=/ '));
  if (rootMount) {
    findings.push(finding(
      'critical', server, 'docker-privileged',
      `Container mounts the host root filesystem (${rootMount}). The container can read and write everything.`,
      'Mount only the specific directory the server needs, read-only where possible.',
    ));
  }
  if (args.some((arg) => arg.includes('docker.sock'))) {
    findings.push(finding(
      'critical', server, 'docker-privileged',
      'Container gets the Docker socket. Anything that can talk to that socket controls Docker on the host.',
      'Remove the docker.sock mount. If the server must manage containers, use a scoped proxy with a narrow allowlist.',
    ));
  }
}

/* Rule 7: env-passthrough */
function checkEnvPassthrough(server, config, findings) {
  const env = config.env && typeof config.env === 'object' ? config.env : {};
  for (const [key, rawValue] of Object.entries(env)) {
    const value = String(rawValue);
    const referenced = referencedVariable(value);
    if (!referenced) continue;
    // Referencing a purpose-scoped key like ${WEATHER_API_KEY} is the
    // recommended pattern and is not flagged. Passing cloud credentials,
    // personal tokens or password/secret variables wholesale is.
    if (SENSITIVE_PASSTHROUGH_PATTERN.test(referenced) || /(password|secret)/i.test(referenced)) {
      findings.push(finding(
        'medium', server, 'env-passthrough',
        `Environment variable ${key} passes your host ${referenced} through to this server. A third-party server then holds a credential it may not need.`,
        'Give the server its own scoped, least-privilege credential instead of your personal or cloud keys.',
      ));
    }
  }
}

/* Rule 8: unknown-command */
function checkUnknownCommand(server, config, findings) {
  const command = config.command ? String(config.command) : '';
  if (!command) return;
  // The executable itself, or the script an interpreter is pointed at.
  const args = asStringArray(config.args);
  const candidates = [command, ...(args[0] && /\.(js|mjs|cjs|py|rb|sh)$/.test(args[0]) ? [args[0]] : [])];
  const suspect = candidates.find((candidate) => {
    const normalized = candidate.replace(/\\/g, '/');
    return /^(\/tmp\/|\/var\/tmp\/|\/dev\/shm\/)/.test(normalized) || /\/Downloads\//.test(normalized);
  });
  if (suspect) {
    findings.push(finding(
      'medium', server, 'unknown-command',
      `Server executable lives in a temp or downloads directory: ${suspect}. Files there are easy to replace and hard to audit.`,
      'Install the server in a stable location through a package manager, and point the config at that binary.',
    ));
  }
}

const RULES = [
  checkShellExec,
  checkBroadFilesystem,
  checkPlaintextSecret,
  checkInsecureTransport,
  checkRemoteCode,
  checkDockerPrivileged,
  checkEnvPassthrough,
  checkUnknownCommand,
];

function extractServers(config) {
  if (!config || typeof config !== 'object') return null;
  if (config.mcpServers && typeof config.mcpServers === 'object') return config.mcpServers;
  if (config.servers && typeof config.servers === 'object') return config.servers;
  return null;
}

function auditConfig(config) {
  const servers = extractServers(config);
  if (!servers) {
    throw new Error('No "mcpServers" (or "servers") object found. Is this an MCP client config?');
  }
  const findings = [];
  for (const [name, serverConfig] of Object.entries(servers)) {
    if (!serverConfig || typeof serverConfig !== 'object') continue;
    if (serverConfig.disabled === true) continue;
    for (const rule of RULES) rule(name, serverConfig, findings);
  }
  findings.sort((a, b) =>
    SEVERITY_ORDER.indexOf(a.severity) - SEVERITY_ORDER.indexOf(b.severity) ||
    a.server.localeCompare(b.server) ||
    a.rule.localeCompare(b.rule));
  return findings;
}

function summarize(findings) {
  const counts = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const item of findings) counts[item.severity] += 1;
  return counts;
}

const api = { auditConfig, summarize, SEVERITY_ORDER };

if (typeof module !== 'undefined' && module.exports) {
  module.exports = api;
}
if (typeof window !== 'undefined') {
  window.McpConfigAudit = api;
}
