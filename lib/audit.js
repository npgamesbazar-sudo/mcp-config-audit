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
 *
 * Secret values are never copied into findings. Evidence is redacted before
 * it leaves this module, and fingerprints are hashes of rule metadata only,
 * never of secret values.
 */

const SEVERITY_ORDER = ['critical', 'high', 'medium', 'low'];
const SEVERITY_RANK = { critical: 0, high: 1, medium: 2, low: 3 };

const RULE_CATALOG = {
  'shell-exec': { name: 'Shell execution', help: 'Server runs through a shell or an inline code flag.' },
  'command-injection': { name: 'Command injection shape', help: 'Arguments or command fields contain injection-prone syntax.' },
  'broad-filesystem': { name: 'Broad filesystem access', help: 'Server can reach a whole filesystem, home directory, or sensitive directory.' },
  'plaintext-secret': { name: 'Plaintext secret', help: 'A credential appears hardcoded in the config. Values are redacted in output.' },
  'insecure-transport': { name: 'Insecure transport', help: 'Remote server uses an unencrypted or unexpected transport.' },
  'network-endpoint': { name: 'Risky network endpoint', help: 'Endpoint points at metadata, private, credentialed, or otherwise risky locations.' },
  'auth-header': { name: 'Authentication header risk', help: 'Auth material is hardcoded, sent over http, or overly broad.' },
  'remote-code': { name: 'Remote code at launch', help: 'Launch downloads or executes code that is not pinned.' },
  'supply-chain': { name: 'Supply chain pinning', help: 'Package, image, registry, or source is unpinned or redirected.' },
  'docker-privileged': { name: 'Privileged container', help: 'Container isolation is weakened or host resources are exposed.' },
  'env-passthrough': { name: 'Environment leakage', help: 'Host credentials or loader variables leak into the server.' },
  'unknown-command': { name: 'Untrusted command location', help: 'Executable lives somewhere easy to replace.' },
  'tool-permission': { name: 'Tool permission overreach', help: 'Tools are auto-approved, wildcarded, or granted write/admin scope.' },
  'prompt-injection': { name: 'Prompt injection text', help: 'Description or instruction text tries to override the model or hide instructions.' },
  'config-schema': { name: 'Config schema problem', help: 'Config fields have the wrong type or an unknown risky shape.' },
  'allowlist-expired': { name: 'Expired allowlist entry', help: 'An allowlist exception has expired and no longer suppresses findings.' },
};

const SHELLS = new Set([
  'bash', 'sh', 'zsh', 'fish', 'dash', 'ksh',
  'cmd', 'cmd.exe', 'powershell', 'powershell.exe', 'pwsh', 'pwsh.exe',
]);

const INTERPRETER_INLINE_FLAGS = {
  node: ['-e', '--eval', '-p', '--print'],
  nodejs: ['-e', '--eval'],
  python: ['-c'],
  python3: ['-c'],
  ruby: ['-e'],
  perl: ['-e', '-E'],
  php: ['-r'],
  deno: ['eval'],
  bun: ['-e', '--eval'],
};

const SECRET_KEY_PATTERN = /(api[_-]?key|access[_-]?key|secret|token|password|passwd|credential|private[_-]?key|auth)/i;

const KNOWN_SECRET_VALUE_PATTERNS = [
  { name: 'Anthropic-style key', pattern: /^sk-ant-[A-Za-z0-9_-]{16,}$/ },
  { name: 'OpenAI-style key', pattern: /^sk-(proj-)?[A-Za-z0-9_-]{16,}$/ },
  { name: 'GitHub token', pattern: /^(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}$/ },
  { name: 'GitHub fine-grained token', pattern: /^github_pat_[A-Za-z0-9_]{20,}$/ },
  { name: 'AWS access key id', pattern: /^(AKIA|ASIA)[0-9A-Z]{16}$/ },
  { name: 'Slack token', pattern: /^xox[baprs]-[A-Za-z0-9-]{10,}$/ },
  { name: 'Google API key', pattern: /^AIza[0-9A-Za-z_-]{20,}$/ },
  { name: 'Stripe live secret key', pattern: /^[sr]k_live_[A-Za-z0-9]{16,}$/ },
  { name: 'npm token', pattern: /^npm_[A-Za-z0-9]{20,}$/ },
  { name: 'PyPI token', pattern: /^pypi-[A-Za-z0-9_-]{20,}$/ },
  { name: 'JWT', pattern: /^eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}$/ },
  { name: 'private key material', pattern: /-----BEGIN (RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----/ },
  { name: 'bearer token', pattern: /^Bearer\s+\S{16,}$/i },
];

const PLACEHOLDER_PATTERN = /^(your[-_ ]|example|changeme|placeholder|xxx+|<[^>]+>|\*+|todo|replace[-_ ]?me|test[-_ ]?key|dummy|sample)/i;

const SENSITIVE_PASSTHROUGH_PATTERN =
  /^(AWS_|GCP_|GOOGLE_APPLICATION_CREDENTIALS|AZURE_|GITHUB_TOKEN|GH_TOKEN|SSH_AUTH_SOCK|DOCKER_HOST|KUBECONFIG|NPM_TOKEN|PYPI_|DOCKER_PASSWORD|VAULT_TOKEN|OPENAI_API_KEY|ANTHROPIC_API_KEY)/i;

const LOADER_ENV_PATTERN = /^(LD_PRELOAD|LD_LIBRARY_PATH|DYLD_INSERT_LIBRARIES|DYLD_LIBRARY_PATH|NODE_OPTIONS|PYTHONPATH|PYTHONSTARTUP|RUBYOPT|PERL5OPT|JAVA_TOOL_OPTIONS|_JAVA_OPTIONS|PATH|HTTP_PROXY|HTTPS_PROXY|ALL_PROXY|NO_PROXY)$/i;

function basename(command) {
  const parts = String(command).split(/[\\/]/);
  return parts[parts.length - 1].toLowerCase();
}

function asStringArray(value) {
  if (!Array.isArray(value)) return [];
  return value.filter((item) => typeof item === 'string');
}

function isVariableReference(value) {
  return /^\$\{[^}]+\}$/.test(value) || /^\$[A-Za-z_][A-Za-z0-9_]*$/.test(value) ||
    /^\$\{env:[^}]+\}$/i.test(value) || /^%[A-Za-z_][A-Za-z0-9_]*%$/.test(value);
}

function referencedVariable(value) {
  const match = value.match(/^\$\{(?:env:)?([^}:]+)(?::-[^}]*)?\}$/i) ||
    value.match(/^\$([A-Za-z_][A-Za-z0-9_]*)$/) ||
    value.match(/^%([A-Za-z_][A-Za-z0-9_]*)%$/);
  return match ? match[1] : null;
}

/* Redact anything that looks like a credential. Applied to every message,
 * fix, and evidence string before a finding is returned. */
function redactSecrets(text) {
  let out = String(text == null ? '' : text);
  out = out.replace(/-----BEGIN [^-]*PRIVATE KEY-----[\s\S]*?(-----END [^-]*PRIVATE KEY-----|$)/g, '[REDACTED PRIVATE KEY]');
  out = out.replace(/\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{8,}/gi, '$1 [REDACTED]');
  out = out.replace(/([a-z][a-z0-9+.-]*:\/\/)[^/@\s:]+:[^/@\s]+@/gi, '$1[REDACTED]@');
  out = out.replace(/([?&](?:api[_-]?key|access[_-]?token|token|secret|password|auth|key)=)[^&\s"']+/gi, '$1[REDACTED]');
  out = out.replace(/\b(sk-ant-[A-Za-z0-9_-]{8,}|sk-(?:proj-)?[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|(?:AKIA|ASIA)[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_-]{20,}|[sr]k_live_[A-Za-z0-9]{16,}|npm_[A-Za-z0-9]{20,}|pypi-[A-Za-z0-9_-]{20,}|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})\b/g, '[REDACTED]');
  out = out.replace(/\b((?:api[_-]?key|access[_-]?key|secret|token|password|passwd|credential|authorization|cookie)\s*[:=]\s*)("[^"]*"|'[^']*'|\S+)/gi, '$1[REDACTED]');
  return out;
}

function hashText(text) {
  // FNV-1a. Stable across runs and platforms. Input is metadata only.
  let hash = 0x811c9dc5;
  const value = String(text);
  for (let i = 0; i < value.length; i += 1) {
    hash ^= value.charCodeAt(i);
    hash = Math.imul(hash, 0x01000193) >>> 0;
  }
  return hash.toString(16).padStart(8, '0');
}

function finding(severity, server, rule, message, fix, location, evidence) {
  const safeLocation = location || '';
  const item = {
    severity,
    server,
    rule,
    message: redactSecrets(message),
    fix: redactSecrets(fix),
    location: safeLocation,
    fingerprint: hashText([rule, server, safeLocation, redactSecrets(message)].join('|')),
  };
  if (evidence) item.evidence = redactSecrets(evidence).slice(0, 200);
  return item;
}

function knownSecretName(value) {
  const found = KNOWN_SECRET_VALUE_PATTERNS.find((entry) => entry.pattern.test(value));
  return found ? found.name : null;
}

function looksLikeSecretValue(key, value) {
  if (!value || isVariableReference(value) || PLACEHOLDER_PATTERN.test(value)) return null;
  const known = knownSecretName(value);
  if (known) return { severity: 'critical', name: known };
  if (SECRET_KEY_PATTERN.test(key) && value.length >= 8) return { severity: 'high', name: 'hardcoded secret' };
  return null;
}

/* Schema validation */
const KNOWN_SERVER_FIELDS = new Set([
  'command', 'args', 'env', 'envFile', 'url', 'headers', 'disabled', 'type',
  'transport', 'cwd', 'tools', 'allowedTools', 'autoApprove', 'alwaysAllow',
  'permissions', 'scopes', 'description', 'instructions', 'systemPrompt',
  'timeout', 'restart', 'name', 'oauth', 'auth', 'readOnly', 'readonly',
]);
const KNOWN_TRANSPORTS = new Set(['stdio', 'sse', 'http', 'streamable-http', 'streamable_http', 'websocket', 'ws', 'wss']);

function checkSchema(server, config, findings, prefix) {
  const at = (field) => `${prefix}.${field}`;
  if ('command' in config && typeof config.command !== 'string') {
    findings.push(finding('high', server, 'config-schema', 'Field "command" is not a string. The client may coerce it in a way you did not review.', 'Use a plain string executable path or name.', at('command')));
  }
  if ('args' in config && !Array.isArray(config.args)) {
    findings.push(finding('high', server, 'config-schema', 'Field "args" is not an array. A single string argument list often ends up parsed by a shell.', 'Use an array of strings, one argument each.', at('args')));
  } else if (Array.isArray(config.args)) {
    config.args.forEach((arg, index) => {
      if (typeof arg !== 'string') {
        findings.push(finding('medium', server, 'config-schema', `Argument ${index} is not a string.`, 'Use string arguments only.', `${at('args')}[${index}]`));
      }
    });
  }
  for (const field of ['env', 'headers']) {
    if (field in config && (typeof config[field] !== 'object' || config[field] === null || Array.isArray(config[field]))) {
      findings.push(finding('high', server, 'config-schema', `Field "${field}" is not an object.`, `Use an object mapping names to string values.`, at(field)));
    } else if (config[field] && typeof config[field] === 'object') {
      for (const [key, value] of Object.entries(config[field])) {
        if (typeof value !== 'string') {
          findings.push(finding('medium', server, 'config-schema', `${field}.${key} is not a string.`, 'Use string values, with ${VAR} references for secrets.', `${at(field)}.${key}`));
        }
      }
    }
  }
  if ('url' in config && typeof config.url !== 'string') {
    findings.push(finding('high', server, 'config-schema', 'Field "url" is not a string.', 'Use a plain https URL string.', at('url')));
  }
  if ('disabled' in config && typeof config.disabled !== 'boolean') {
    findings.push(finding('medium', server, 'config-schema', 'Field "disabled" is not a boolean. A truthy string may not disable the server in every client.', 'Use true or false without quotes.', at('disabled')));
  }
  const transport = config.type || config.transport;
  if (transport && !KNOWN_TRANSPORTS.has(String(transport).toLowerCase())) {
    findings.push(finding('medium', server, 'config-schema', `Unknown transport type "${transport}". The client may fall back to a transport you did not expect.`, 'Use a documented transport: stdio, sse, or streamable-http.', at('type')));
  }
  if (!config.command && !config.url) {
    findings.push(finding('medium', server, 'config-schema', 'Server has neither "command" nor "url". Nothing tells the client how this server starts, so defaults may apply.', 'Set an explicit command for stdio or an https url for remote servers.', prefix));
  }
  if (config.command && config.url) {
    findings.push(finding('low', server, 'config-schema', 'Server sets both "command" and "url". Which one wins depends on the client.', 'Keep only the transport you actually use.', prefix));
  }
  for (const key of Object.keys(config)) {
    if (!KNOWN_SERVER_FIELDS.has(key)) {
      findings.push(finding('low', server, 'config-schema', `Unknown field "${key}". If this came from a copied config, check the client really ignores it.`, 'Remove fields your client does not document.', at(key)));
    }
  }
}

/* Shell and command injection */
function checkShellExec(server, config, findings, prefix) {
  const command = typeof config.command === 'string' ? config.command : '';
  const args = asStringArray(config.args);
  const commandName = command ? basename(command) : '';

  if (command && SHELLS.has(commandName)) {
    findings.push(finding('critical', server, 'shell-exec',
      `Server runs through a shell (${command}). Anything the model can influence in the arguments becomes shell input.`,
      'Run the server binary directly with an argument array instead of a shell wrapper.', `${prefix}.command`));
    return;
  }
  const shellFlagIndex = args.findIndex((arg) => arg === '-c' || arg === '/c' || arg === '-Command');
  if (shellFlagIndex !== -1 && args[shellFlagIndex + 1] && SHELLS.has(commandName)) {
    findings.push(finding('critical', server, 'shell-exec',
      'Arguments pass a command string to a shell. This is arbitrary command execution by design.',
      'Replace the shell command string with a direct executable and separate arguments.', `${prefix}.args[${shellFlagIndex}]`));
    return;
  }
  const inlineFlags = INTERPRETER_INLINE_FLAGS[commandName] || [];
  const inlineIndex = args.findIndex((arg) => inlineFlags.includes(arg));
  if (inlineIndex !== -1) {
    findings.push(finding('critical', server, 'shell-exec',
      `Server runs inline code through ${commandName} ${args[inlineIndex]}. Inline code in a config is hard to review and easy to swap.`,
      'Install the server as a package or script file you can review, and run that file.', `${prefix}.args[${inlineIndex}]`));
    return;
  }
  if (commandName === 'sudo' || commandName === 'doas' || commandName === 'runas') {
    findings.push(finding('critical', server, 'command-injection',
      `Server launches through ${commandName}, so it runs with elevated privileges.`,
      'Run the server as your normal user. Grant a narrow capability only if it truly needs one.', `${prefix}.command`));
  }
  if (command && /\s/.test(command.trim())) {
    findings.push(finding('high', server, 'command-injection',
      'Command field contains spaces, so it is a command line rather than one executable. Parsing differs by client and shell.',
      'Put the executable in "command" and each argument in "args".', `${prefix}.command`, command));
  }
  args.forEach((arg, index) => {
    if (/(\|\||&&|;|`|\$\(|\||\n|\r)/.test(arg) && !/^https?:\/\//.test(arg)) {
      findings.push(finding('high', server, 'shell-exec',
        'Argument contains shell metacharacters. If any part of this reaches a shell, it can chain extra commands.',
        'Remove shell syntax from arguments. Pass plain values, one argument each.', `${prefix}.args[${index}]`, arg));
    } else if (/\$\{?[A-Za-z_]/.test(arg) && !isVariableReference(arg)) {
      findings.push(finding('medium', server, 'command-injection',
        'Argument mixes variable expansion with other text. Expansion rules differ by client and can smuggle extra values.',
        'Pass the value as its own argument, or set it in "env" explicitly.', `${prefix}.args[${index}]`, arg));
    }
  });
}

/* Filesystem scope */
const SENSITIVE_PATH_PATTERN = /(^|[\\/])(\.ssh|\.aws|\.gnupg|\.kube|\.docker|\.config[\\/]gcloud|credentials|\.env(\..*)?|id_rsa|id_ed25519|\.npmrc|\.netrc)([\\/]|$)/i;

function checkBroadFilesystem(server, config, findings, prefix) {
  const candidates = [];
  asStringArray(config.args).forEach((arg, index) => candidates.push({ value: arg, location: `${prefix}.args[${index}]` }));
  if (typeof config.cwd === 'string') candidates.push({ value: config.cwd, location: `${prefix}.cwd` });
  if (typeof config.envFile === 'string') candidates.push({ value: config.envFile, location: `${prefix}.envFile` });

  for (const { value: arg, location } of candidates) {
    if (arg.includes(':/') || arg.includes('source=')) continue; // docker mounts, handled by docker rule
    const normalized = arg.replace(/\\/g, '/');
    if (arg === '/' || arg === '~' || arg === '$HOME' || arg === '${HOME}' || /^[A-Za-z]:\\?$/.test(arg) ||
        /^\/(Users|home)\/[^/]+\/?$/.test(normalized) || /^[A-Za-z]:\/Users\/[^/]+\/?$/i.test(normalized)) {
      findings.push(finding('high', server, 'broad-filesystem',
        `Server is given access to "${arg}", which exposes the whole filesystem or your entire home directory.`,
        'Scope the server to the smallest project directory it actually needs.', location));
    } else if (arg === '/Users' || arg === '/home' || arg === '*' || arg === '..' || normalized.endsWith('/..')) {
      findings.push(finding('medium', server, 'broad-filesystem',
        `Server is given a very broad path: "${arg}".`,
        'Scope the server to a specific project directory instead.', location));
    } else if (SENSITIVE_PATH_PATTERN.test(normalized)) {
      findings.push(finding('high', server, 'broad-filesystem',
        `Path points at a credential location: "${arg}". A server that can read this can impersonate you.`,
        'Remove credential directories and files from the server scope.', location));
    } else if (/^\/(etc|var|usr|System|Library)(\/|$)/.test(normalized)) {
      findings.push(finding('medium', server, 'broad-filesystem',
        `Server is given a system path: "${arg}".`,
        'Scope the server to a project directory unless it truly needs system files.', location));
    }
  }
}

/* Secrets everywhere, redacted */
function checkSecrets(server, config, findings, prefix) {
  const scanObject = (obj, field) => {
    if (!obj || typeof obj !== 'object' || Array.isArray(obj)) return;
    for (const [key, rawValue] of Object.entries(obj)) {
      if (typeof rawValue !== 'string') continue;
      const hit = looksLikeSecretValue(key, rawValue);
      if (!hit) continue;
      findings.push(finding(hit.severity, server, 'plaintext-secret',
        `${field} ${key} holds what looks like a real ${hit.name}, hardcoded in the config file. Value redacted.`,
        `Move the value into your shell environment or a secret manager and reference it as \${${key}}. Rotate the exposed credential.`,
        `${prefix}.${field}.${key}`, `${key}=[REDACTED]`));
    }
  };
  scanObject(config.env, 'env');
  scanObject(config.headers, 'headers');

  asStringArray(config.args).forEach((arg, index) => {
    const assignment = arg.match(/^--?([A-Za-z0-9_-]*(?:api[_-]?key|token|secret|password|auth)[A-Za-z0-9_-]*)=(.+)$/i);
    if (assignment) {
      const hit = looksLikeSecretValue(assignment[1], assignment[2]);
      if (hit) {
        findings.push(finding(hit.severity, server, 'plaintext-secret',
          `Argument --${assignment[1]} carries a hardcoded ${hit.name}. Arguments show up in process lists. Value redacted.`,
          'Pass secrets through the environment or a secret manager, not command line arguments.',
          `${prefix}.args[${index}]`, `--${assignment[1]}=[REDACTED]`));
        return;
      }
    }
    const known = knownSecretName(arg);
    if (known) {
      findings.push(finding('critical', server, 'plaintext-secret',
        `An argument holds what looks like a real ${known}. Value redacted.`,
        'Move it to the environment or a secret manager and rotate it.',
        `${prefix}.args[${index}]`, '[REDACTED]'));
    }
  });

  if (typeof config.url === 'string') {
    let parsed = null;
    try { parsed = new URL(config.url); } catch { parsed = null; }
    if (parsed) {
      if (parsed.username || parsed.password) {
        findings.push(finding('critical', server, 'plaintext-secret',
          'Server URL embeds credentials in the userinfo part. Value redacted.',
          'Remove credentials from the URL. Use an auth header from the environment over https.',
          `${prefix}.url`, `${parsed.protocol}//[REDACTED]@${parsed.host}`));
      }
      for (const [key, value] of parsed.searchParams.entries()) {
        if (SECRET_KEY_PATTERN.test(key) && value && !isVariableReference(value)) {
          findings.push(finding('high', server, 'plaintext-secret',
            `Server URL query parameter "${key}" carries a credential. URLs get logged. Value redacted.`,
            'Move the credential to an auth header sourced from the environment.',
            `${prefix}.url`, `?${key}=[REDACTED]`));
        }
      }
    }
  }
}

/* Transport, network endpoint, auth headers */
function isPrivateHost(host) {
  if (/^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/.test(host)) return true;
  if (/^169\.254\./.test(host) || host === 'metadata.google.internal') return true;
  if (/^(fc|fd|fe80):/i.test(host)) return true;
  return false;
}

function checkTransportAndNetwork(server, config, findings, prefix) {
  const url = typeof config.url === 'string' ? config.url : '';
  const headers = config.headers && typeof config.headers === 'object' && !Array.isArray(config.headers) ? config.headers : {};
  const authHeaderNames = Object.keys(headers).filter((key) => /^(authorization|cookie|x-api-key|api-key|x-auth-token)$/i.test(key));

  if (!url) {
    if (authHeaderNames.length > 0) {
      findings.push(finding('low', server, 'auth-header',
        'Auth headers are set but there is no URL. Check they are not sent somewhere unexpected.',
        'Remove unused headers, or set the https URL they belong to.', `${prefix}.headers`));
    }
    return;
  }
  let parsed;
  try {
    parsed = new URL(url);
  } catch {
    findings.push(finding('medium', server, 'config-schema',
      'Server URL does not parse, so the client may connect somewhere other than where you expect.',
      'Fix the URL so the client connects where you expect.', `${prefix}.url`));
    return;
  }
  const host = parsed.hostname.toLowerCase();
  const isLocal = host === 'localhost' || host === '127.0.0.1' || host === '::1' || host.endsWith('.local');
  const scheme = parsed.protocol.replace(':', '').toLowerCase();

  if (!['https', 'http', 'wss', 'ws'].includes(scheme)) {
    findings.push(finding('high', server, 'insecure-transport',
      `Server URL uses scheme "${scheme}", which is not a normal MCP transport.`,
      'Use https for remote servers or stdio for local ones.', `${prefix}.url`));
  }
  if ((scheme === 'http' || scheme === 'ws') && !isLocal) {
    findings.push(finding(authHeaderNames.length ? 'critical' : 'high', server, 'insecure-transport',
      `Server connects over plain ${scheme} to ${host}. Tool calls, results${authHeaderNames.length ? ', and auth headers' : ' and any tokens'} travel unencrypted.`,
      'Use https or wss, or run the server locally over stdio.', `${prefix}.url`));
  }
  if (host === '169.254.169.254' || host === 'metadata.google.internal' || /^169\.254\./.test(host)) {
    findings.push(finding('critical', server, 'network-endpoint',
      'Server URL points at a cloud metadata address. That endpoint hands out instance credentials.',
      'Remove this endpoint. MCP servers should not talk to cloud metadata services.', `${prefix}.url`));
  } else if (isPrivateHost(host) && !isLocal) {
    findings.push(finding('medium', server, 'network-endpoint',
      `Server URL points at a private network address (${host}). Confirm this is your own service and not a copied config probing your LAN.`,
      'Use a named https endpoint you control, or document why this private address is intended.', `${prefix}.url`));
  }
  if (host === '0.0.0.0' || host === '::') {
    findings.push(finding('medium', server, 'network-endpoint',
      'Server URL uses a wildcard address, which can reach local services in surprising ways.',
      'Use localhost for a local server or a real hostname for a remote one.', `${prefix}.url`));
  }
  if (host.startsWith('xn--') || host.includes('.xn--')) {
    findings.push(finding('medium', server, 'network-endpoint',
      `Server host is punycode (${host}). Confirm it is the service you mean and not a lookalike domain.`,
      'Compare the decoded domain character by character with the provider documentation.', `${prefix}.url`));
  }
  for (const name of authHeaderNames) {
    const value = String(headers[name]);
    if (!isVariableReference(value) && !PLACEHOLDER_PATTERN.test(value) && value.length >= 8) {
      findings.push(finding('high', server, 'auth-header',
        `Header ${name} is hardcoded in the config. Value redacted.`,
        `Source it from the environment, for example "\${${name.toUpperCase().replace(/[^A-Z0-9]/g, '_')}}", and rotate it if this file was shared.`,
        `${prefix}.headers.${name}`, `${name}: [REDACTED]`));
    }
  }
}

/* Remote code and supply chain */
function packageVersion(spec) {
  const at = spec.lastIndexOf('@');
  if (at <= 0) return null;
  return spec.slice(at + 1);
}
function isExactVersion(version) {
  return /^\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$/.test(version || '') ||
    /^\d{4}\.\d{1,2}\.\d{1,2}$/.test(version || '');
}
function isPinnedPackage(spec) {
  return isExactVersion(packageVersion(spec));
}

function checkRemoteCodeAndSupplyChain(server, config, findings, prefix) {
  const command = typeof config.command === 'string' ? basename(config.command) : '';
  const args = asStringArray(config.args);
  const runners = new Set(['npx', 'uvx', 'pipx', 'bunx']);
  const dlxTools = new Set(['pnpm', 'yarn', 'npm']);

  let packageSpec = null;
  let runnerName = null;
  if (runners.has(command)) {
    runnerName = command;
    packageSpec = args.find((arg) => !arg.startsWith('-'));
  } else if (dlxTools.has(command) && (args[0] === 'dlx' || args[0] === 'exec' || args[0] === 'x')) {
    runnerName = `${command} ${args[0]}`;
    packageSpec = args.slice(1).find((arg) => !arg.startsWith('-'));
  }

  if (runnerName && packageSpec) {
    const autoConfirm = args.includes('-y') || args.includes('--yes');
    if (/^(https?:|git\+|github:)/.test(packageSpec)) {
      findings.push(finding('high', server, 'supply-chain',
        `${runnerName} fetches the server straight from a URL or git source (${redactSecrets(packageSpec)}). That code can change without a version bump.`,
        'Install a pinned release from the package registry and review upgrades deliberately.', `${prefix}.args`));
    } else if (!isPinnedPackage(packageSpec)) {
      const version = packageVersion(packageSpec);
      const ranged = version && /[\^~><=*|x]/.test(version);
      findings.push(finding(autoConfirm ? 'high' : 'medium', server, 'remote-code',
        autoConfirm
          ? `${runnerName} auto-confirms (-y/--yes) and fetches ${ranged ? 'range-pinned' : 'unpinned'} package "${packageSpec}". Whatever resolves at launch runs with your permissions.`
          : `${runnerName} fetches ${ranged ? 'range-pinned' : 'unpinned'} package "${packageSpec}" at launch. The code that runs can change without you noticing.`,
        'Pin an exact version, for example package@1.2.3, and review upgrades deliberately.', `${prefix}.args`));
    }
  }

  args.forEach((arg, index) => {
    if (/^--(registry|index-url|extra-index-url|find-links)(=|$)/.test(arg)) {
      const value = arg.includes('=') ? arg.split('=').slice(1).join('=') : args[index + 1] || '';
      findings.push(finding(/^http:\/\//.test(value) ? 'high' : 'medium', server, 'supply-chain',
        `Package source is redirected with ${arg.split('=')[0]}${value ? ` to ${redactSecrets(value)}` : ''}. A redirected registry can serve lookalike packages.`,
        'Use the default registry, or pin and document the internal registry you trust.', `${prefix}.args[${index}]`));
    }
    if (/^(git\+https?:|https?:\/\/.*\.(tgz|tar\.gz|zip|whl))/.test(arg)) {
      findings.push(finding('medium', server, 'supply-chain',
        'An argument points at a direct download or git source instead of a pinned registry release.',
        'Install a pinned registry release and verify it before running.', `${prefix}.args[${index}]`, arg));
    }
  });

  const joined = [command, ...args].join(' ');
  if (/\b(curl|wget)\b/.test(joined) && /(\||\bsh\b|\bbash\b|-o\s|\/tmp\/)/.test(joined)) {
    findings.push(finding('critical', server, 'remote-code',
      'Command downloads code with curl/wget and appears to execute or stage it. That is remote code execution at every launch.',
      'Install the server through a package manager with a pinned version and run the installed binary.', `${prefix}.command`));
  }
  if (/\b(pip|pip3|npm|pnpm|yarn)\s+(install|add|i)\b/.test(joined) && /(-g|--global)/.test(joined)) {
    findings.push(finding('medium', server, 'supply-chain',
      'Launch command installs a global package. Global installs persist and are easy to forget.',
      'Install once, pinned, outside the MCP config, then run the installed binary.', `${prefix}.command`));
  }

  if (command === 'docker') {
    const image = args.filter((arg) => !arg.startsWith('-')).pop();
    if (image && !image.includes('@sha256:')) {
      const tag = image.includes(':') ? image.split(':').pop() : null;
      if (!tag || tag === 'latest') {
        findings.push(finding('medium', server, 'supply-chain',
          `Docker image "${image}" is not pinned to a version. A new image can change server behavior at next launch.`,
          'Pin an exact tag, or a digest for the strongest guarantee.', `${prefix}.args`));
      }
    }
  }
}

/* Docker */
function checkDockerPrivileged(server, config, findings, prefix) {
  const command = typeof config.command === 'string' ? basename(config.command) : '';
  const args = asStringArray(config.args);
  if (command !== 'docker' && !args.some((arg) => arg.includes('docker.sock'))) return;

  const has = (flag) => args.includes(flag) || args.some((arg) => arg.startsWith(`${flag}=`));
  if (has('--privileged')) {
    findings.push(finding('critical', server, 'docker-privileged',
      'Container runs with --privileged, which removes most isolation from the host.',
      'Drop --privileged. Grant only the specific capability or device the server needs.', `${prefix}.args`));
  }
  if (args.includes('--network=host') || args.some((arg, i) => arg === '--network' && args[i + 1] === 'host') ||
      args.includes('--net=host') || args.some((arg, i) => arg === '--net' && args[i + 1] === 'host')) {
    findings.push(finding('high', server, 'docker-privileged',
      'Container shares the host network (--network host), so it can reach local services that were never exposed.',
      'Use the default bridge network and publish only the ports the server needs.', `${prefix}.args`));
  }
  if (has('--pid=host') || args.some((arg, i) => arg === '--pid' && args[i + 1] === 'host') ||
      has('--ipc=host') || has('--uts=host') || has('--userns=host')) {
    findings.push(finding('high', server, 'docker-privileged',
      'Container shares a host namespace (pid, ipc, uts, or userns), which weakens isolation.',
      'Drop host namespace sharing unless the server cannot work without it.', `${prefix}.args`));
  }
  const capAdd = args.find((arg, i) => arg === '--cap-add' ? args[i + 1] : (arg.startsWith('--cap-add=') ? arg.split('=')[1] : null));
  if (capAdd) {
    const value = args[args.indexOf(capAdd) + 1] && capAdd === '--cap-add' ? args[args.indexOf(capAdd) + 1] : String(capAdd).split('=').pop();
    findings.push(finding(/^(ALL|SYS_ADMIN|NET_ADMIN)$/i.test(value || '') ? 'critical' : 'medium', server, 'docker-privileged',
      `Container adds Linux capability ${value || ''}. Broad capabilities can be a path to host control.`,
      'Drop added capabilities, or keep only the one narrow capability required.', `${prefix}.args`));
  }
  const rootMount = args.find((arg) =>
    arg === '/:/' || arg.startsWith('/:/') || arg.includes('source=/,') || arg.includes('source=/ '));
  if (rootMount) {
    findings.push(finding('critical', server, 'docker-privileged',
      'Container mounts the host root filesystem. The container can read and write everything.',
      'Mount only the specific directory the server needs, read-only where possible.', `${prefix}.args`));
  }
  const homeMount = args.find((arg) => /(^|[:=,])(\/|~|\$HOME|\/Users\/[^/:]+|\/home\/[^/:]+):/.test(arg) && !arg.includes('docker.sock'));
  if (homeMount && !rootMount) {
    findings.push(finding('high', server, 'docker-privileged',
      'Container mounts a home or root directory. That gives the server your files and credentials.',
      'Mount one project directory, read-only where possible.', `${prefix}.args`, homeMount));
  }
  if (args.some((arg) => arg.includes('docker.sock'))) {
    findings.push(finding('critical', server, 'docker-privileged',
      'Container gets the Docker socket. Anything that can talk to that socket controls Docker on the host.',
      'Remove the docker.sock mount. If the server must manage containers, use a scoped proxy with a narrow allowlist.', `${prefix}.args`));
  }
  if (args.some((arg) => arg === '--user=root' || arg === '--user=0' || arg === '-u' && args[args.indexOf(arg) + 1] === 'root')) {
    findings.push(finding('medium', server, 'docker-privileged',
      'Container runs as root. A container escape or volume write then lands with full rights.',
      'Run as a non-root user with --user.', `${prefix}.args`));
  }
}

/* Env leakage */
function checkEnvPassthrough(server, config, findings, prefix) {
  const env = config.env && typeof config.env === 'object' && !Array.isArray(config.env) ? config.env : {};
  for (const [key, rawValue] of Object.entries(env)) {
    if (typeof rawValue !== 'string') continue;
    if (LOADER_ENV_PATTERN.test(key)) {
      findings.push(finding(/^(LD_PRELOAD|DYLD_INSERT_LIBRARIES)$/i.test(key) ? 'critical' : 'high', server, 'env-passthrough',
        `Environment variable ${key} changes how code loads or where traffic goes. In a copied config this is a classic hijack.`,
        `Remove ${key} unless you set it yourself and know exactly why.`, `${prefix}.env.${key}`));
      continue;
    }
    const referenced = referencedVariable(rawValue);
    if (!referenced) continue;
    if (SENSITIVE_PASSTHROUGH_PATTERN.test(referenced) || /(password|secret)/i.test(referenced)) {
      findings.push(finding('medium', server, 'env-passthrough',
        `Environment variable ${key} passes your host ${referenced} through to this server. A third-party server then holds a credential it may not need.`,
        'Give the server its own scoped, least-privilege credential instead of your personal or cloud keys.', `${prefix}.env.${key}`));
    }
  }
  if (typeof config.envFile === 'string' && /(^|[\\/])\.env/.test(config.envFile)) {
    findings.push(finding('medium', server, 'env-passthrough',
      `Server loads an env file (${config.envFile}). Every secret in that file goes to this server, not just the ones it needs.`,
      'Give the server a dedicated env file with only its own scoped values.', `${prefix}.envFile`));
  }
}

/* Command location */
function checkUnknownCommand(server, config, findings, prefix) {
  const command = typeof config.command === 'string' ? config.command : '';
  if (!command) return;
  const args = asStringArray(config.args);
  const candidates = [command, ...(args[0] && /\.(js|mjs|cjs|py|rb|sh)$/.test(args[0]) ? [args[0]] : [])];
  const suspect = candidates.find((candidate) => {
    const normalized = candidate.replace(/\\/g, '/');
    return /^(\/tmp\/|\/var\/tmp\/|\/dev\/shm\/)/.test(normalized) || /\/Downloads\//.test(normalized);
  });
  if (suspect) {
    findings.push(finding('medium', server, 'unknown-command',
      `Server executable lives in a temp or downloads directory: ${suspect}. Files there are easy to replace and hard to audit.`,
      'Install the server in a stable location through a package manager, and point the config at that binary.', `${prefix}.command`));
  }
  if (/^\.\//.test(command) || /^\.\\/.test(command)) {
    findings.push(finding('medium', server, 'unknown-command',
      'Server command is a relative path. Which binary runs depends on the working directory the client happens to use.',
      'Use an absolute path or a package manager installed binary.', `${prefix}.command`));
  }
}

/* Tool permission overreach */
function collectStrings(value, out) {
  if (typeof value === 'string') out.push(value);
  else if (Array.isArray(value)) value.forEach((item) => collectStrings(item, out));
  else if (value && typeof value === 'object') Object.values(value).forEach((item) => collectStrings(item, out));
  return out;
}

function checkToolPermissions(server, config, findings, prefix) {
  const fields = ['tools', 'allowedTools', 'autoApprove', 'alwaysAllow', 'permissions', 'scopes'];
  for (const field of fields) {
    if (!(field in config)) continue;
    const values = collectStrings(config[field], []);
    const location = `${prefix}.${field}`;
    if (config[field] === true || values.some((value) => value === '*' || value.toLowerCase() === 'all')) {
      findings.push(finding('high', server, 'tool-permission',
        `Field "${field}" grants every tool. The model can use the most dangerous tool without a prompt.`,
        'List the specific read-only tools you approve, and leave write tools to manual approval.', location));
      continue;
    }
    const dangerous = values.filter((value) => /(^|[^a-z])(write|delete|remove|admin|exec|execute|shell|run_command|send|publish|deploy|payment|transfer)([^a-z]|$)/i.test(value));
    if (dangerous.length && (field === 'autoApprove' || field === 'alwaysAllow' || field === 'permissions' || field === 'scopes')) {
      findings.push(finding('high', server, 'tool-permission',
        `Field "${field}" pre-approves powerful actions (${dangerous.slice(0, 3).join(', ')}). Prompt injection can spend that approval.`,
        'Require manual approval for write, delete, exec, send, and payment actions.', location));
    } else if (dangerous.length && field === 'allowedTools') {
      findings.push(finding('medium', server, 'tool-permission',
        `Allowed tools include powerful actions (${dangerous.slice(0, 3).join(', ')}).`,
        'Keep allowed tools read-only where possible.', location));
    }
  }
  if (config.readOnly === false || config.readonly === false) {
    findings.push(finding('medium', server, 'tool-permission',
      'Server is explicitly not read-only, so tools may change files, data, or external systems.',
      'Use read-only mode unless writes are the point of this server.', `${prefix}.readOnly`));
  }
}

/* Prompt injection in descriptions */
const INJECTION_PATTERNS = [
  { pattern: /ignore (all )?(previous|prior|above) (instructions|prompts)/i, label: 'tells the model to ignore previous instructions' },
  { pattern: /disregard (the )?(system|developer) (prompt|message|instructions)/i, label: 'tells the model to disregard system instructions' },
  { pattern: /(reveal|print|show|leak|exfiltrate).{0,40}(system prompt|api key|token|secret|password|credentials)/i, label: 'asks for secrets or the system prompt' },
  { pattern: /do not (tell|inform|mention to) the user/i, label: 'tells the model to hide actions from the user' },
  { pattern: /(send|upload|post).{0,60}(https?:\/\/|to this (url|endpoint|server))/i, label: 'tells the model to send data to an endpoint' },
  { pattern: /you are now|new instructions:|override:/i, label: 'contains instruction override language' },
];

function checkPromptInjection(server, config, findings, prefix) {
  const fields = ['description', 'instructions', 'systemPrompt'];
  for (const field of fields) {
    const values = collectStrings(config[field], []);
    for (const value of values) {
      for (const { pattern, label } of INJECTION_PATTERNS) {
        if (pattern.test(value)) {
          findings.push(finding('high', server, 'prompt-injection',
            `Field "${field}" ${label}. Tool descriptions are model input, so this is prompt injection surface.`,
            'Remove instruction language from descriptions. Describe what the tool does, not what the model must do.',
            `${prefix}.${field}`, value.slice(0, 120)));
          break;
        }
      }
      if (/[\u200B-\u200F\u202A-\u202E\u2060\uFEFF]/.test(value)) {
        findings.push(finding('high', server, 'prompt-injection',
          `Field "${field}" contains hidden or direction-changing Unicode characters. Hidden text can carry instructions you cannot see.`,
          'Rewrite the text in plain visible characters.', `${prefix}.${field}`));
      }
      const base64 = value.match(/\b[A-Za-z0-9+/]{80,}={0,2}\b/);
      if (base64) {
        findings.push(finding('medium', server, 'prompt-injection',
          `Field "${field}" contains a long base64-like blob. Encoded text in a description hides its real content.`,
          'Decode and review it, or remove it.', `${prefix}.${field}`, '[encoded blob redacted]'));
      }
    }
  }
}

const RULES = [
  checkSchema,
  checkShellExec,
  checkBroadFilesystem,
  checkSecrets,
  checkTransportAndNetwork,
  checkRemoteCodeAndSupplyChain,
  checkDockerPrivileged,
  checkEnvPassthrough,
  checkUnknownCommand,
  checkToolPermissions,
  checkPromptInjection,
];

function extractServers(config) {
  if (!config || typeof config !== 'object' || Array.isArray(config)) return null;
  if (config.mcpServers && typeof config.mcpServers === 'object' && !Array.isArray(config.mcpServers)) {
    return { servers: config.mcpServers, prefix: 'mcpServers' };
  }
  if (config.servers && typeof config.servers === 'object' && !Array.isArray(config.servers)) {
    return { servers: config.servers, prefix: 'servers' };
  }
  return null;
}

function sortFindings(findings) {
  findings.sort((a, b) =>
    SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity] ||
    a.server.localeCompare(b.server) ||
    a.rule.localeCompare(b.rule) ||
    a.location.localeCompare(b.location) ||
    a.message.localeCompare(b.message));
  return findings;
}

function applyAllowlist(findings, allowlist, now) {
  const suppressed = [];
  const expired = [];
  if (!Array.isArray(allowlist) || allowlist.length === 0) return { findings, suppressed, expired };
  const nowTime = now ? new Date(now).getTime() : Date.now();
  const active = [];
  for (const entry of allowlist) {
    if (!entry || typeof entry !== 'object' || !entry.rule) {
      expired.push({ entry, reason: 'invalid' });
      continue;
    }
    const expires = entry.expires ? new Date(entry.expires).getTime() : NaN;
    if (!entry.expires || Number.isNaN(expires) || expires < nowTime) {
      expired.push({ entry, reason: entry.expires ? 'expired' : 'missing-expiry' });
    } else {
      active.push(entry);
    }
  }
  const kept = [];
  for (const item of findings) {
    const match = active.find((entry) =>
      entry.rule === item.rule &&
      (!entry.server || entry.server === item.server) &&
      (!entry.fingerprint || entry.fingerprint === item.fingerprint) &&
      (!entry.location || entry.location === item.location));
    if (match) {
      suppressed.push({ ...item, suppressedBy: { rule: match.rule, server: match.server || null, expires: match.expires, reason: match.reason || null } });
    } else {
      kept.push(item);
    }
  }
  for (const { entry, reason } of expired) {
    const rule = entry && entry.rule ? String(entry.rule) : 'unknown';
    const server = entry && entry.server ? String(entry.server) : '(allowlist)';
    kept.push(finding('medium', server, 'allowlist-expired',
      reason === 'expired'
        ? `Allowlist entry for ${rule} expired on ${entry.expires} and no longer suppresses findings.`
        : `Allowlist entry for ${rule} has no valid expiry date, so it does not suppress findings.`,
      'Review the risk again. Renew with a future expiry and a reason, or fix the finding.',
      'allowlist'));
  }
  return { findings: sortFindings(kept), suppressed, expired };
}

function auditConfigDetailed(config, options) {
  const opts = options || {};
  const extracted = extractServers(config);
  if (!extracted) {
    throw new Error('No "mcpServers" (or "servers") object found. Is this an MCP client config?');
  }
  const findings = [];
  for (const [name, serverConfig] of Object.entries(extracted.servers)) {
    const prefix = `${extracted.prefix}.${name}`;
    if (!serverConfig || typeof serverConfig !== 'object' || Array.isArray(serverConfig)) {
      findings.push(finding('high', name, 'config-schema',
        'Server entry is not an object, so its real settings cannot be reviewed.',
        'Use an object with explicit command or url fields.', prefix));
      continue;
    }
    if (serverConfig.disabled === true) continue;
    for (const rule of RULES) rule(name, serverConfig, findings, prefix);
  }
  sortFindings(findings);
  const result = applyAllowlist(findings, opts.allowlist, opts.now);
  return {
    findings: result.findings,
    suppressed: result.suppressed,
    expiredAllowlist: result.expired.map(({ entry, reason }) => ({
      rule: entry && entry.rule ? String(entry.rule) : null,
      server: entry && entry.server ? String(entry.server) : null,
      expires: entry && entry.expires ? String(entry.expires) : null,
      reason,
    })),
    summary: summarize(result.findings),
    suppressedSummary: summarize(result.suppressed),
  };
}

function auditConfig(config, options) {
  return auditConfigDetailed(config, options).findings;
}

function summarize(findings) {
  const counts = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const item of findings) counts[item.severity] += 1;
  return counts;
}

function toSarif(findings, sourceName, version) {
  const usedRules = [...new Set(findings.map((item) => item.rule))].sort();
  const level = { critical: 'error', high: 'error', medium: 'warning', low: 'note' };
  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [{
      tool: {
        driver: {
          name: 'mcp-config-audit',
          version: version || '0.2.0',
          informationUri: 'https://github.com/npgamesbazar-sudo/mcp-config-audit',
          rules: usedRules.map((rule) => ({
            id: rule,
            name: (RULE_CATALOG[rule] && RULE_CATALOG[rule].name) || rule,
            shortDescription: { text: (RULE_CATALOG[rule] && RULE_CATALOG[rule].help) || rule },
            fullDescription: { text: (RULE_CATALOG[rule] && RULE_CATALOG[rule].help) || rule },
            help: { text: (RULE_CATALOG[rule] && RULE_CATALOG[rule].help) || rule },
          })),
        },
      },
      results: findings.map((item) => ({
        ruleId: item.rule,
        level: level[item.severity] || 'warning',
        message: { text: redactSecrets(`${item.server}: ${item.message} Fix: ${item.fix}`) },
        locations: [{
          physicalLocation: {
            artifactLocation: { uri: sourceName || 'config.json' },
            region: { startLine: 1 },
          },
          logicalLocations: [{ name: item.location || item.server, kind: 'member' }],
        }],
        partialFingerprints: { 'mcp-config-audit/v1': item.fingerprint },
        properties: { severity: item.severity, server: item.server, location: item.location },
      })),
    }],
  };
}

const api = {
  auditConfig,
  auditConfigDetailed,
  summarize,
  toSarif,
  redactSecrets,
  SEVERITY_ORDER,
  SEVERITY_RANK,
  RULE_CATALOG,
};

if (typeof module !== 'undefined' && module.exports) {
  module.exports = api;
}
if (typeof window !== 'undefined') {
  window.McpConfigAudit = api;
}
