#!/usr/bin/env node
'use strict';

const fs = require('node:fs');
const { auditConfigDetailed, summarize, toSarif, redactSecrets, SEVERITY_ORDER, SEVERITY_RANK } = require('../lib/audit');
const pkg = require('../package.json');

const MAX_BYTES = 5 * 1024 * 1024;

const USAGE = `Usage: mcp-config-audit <config.json> [more.json ...] [options]
       mcp-config-audit - [options]        read config from stdin

Audits MCP client configs (Claude Desktop, Cursor, VS Code style JSON with
an "mcpServers" or "servers" object) for security risks before you run them.
Secret values are redacted in every output format.

Options:
  --format text|json|sarif   output format (default: text)
  --json                     same as --format json
  --sarif                    same as --format sarif
  --allowlist <file>         JSON allowlist with rule, optional server,
                             fingerprint, location, expires date, reason.
                             Expired entries do not suppress findings.
  --fail-on <severity>       critical|high|medium|low|never (default: high)
  --version                  print version
  --help                     print this help

Exit codes: 0 = no findings at or above --fail-on, 1 = findings at or above
--fail-on, 2 = usage error or a config/allowlist could not be read or parsed.`;

function parseArgs(argv) {
  const options = { format: 'text', failOn: 'high', allowlist: null, files: [] };
  const takeValue = (arg, index) => {
    if (arg.includes('=')) return [arg.slice(arg.indexOf('=') + 1), index];
    if (index + 1 >= argv.length) throw new Error(`${arg} needs a value`);
    return [argv[index + 1], index + 1];
  };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--help' || arg === '-h') options.help = true;
    else if (arg === '--version' || arg === '-v') options.version = true;
    else if (arg === '--json') options.format = 'json';
    else if (arg === '--sarif') options.format = 'sarif';
    else if (arg === '--format' || arg.startsWith('--format=')) {
      const [value, next] = takeValue(arg, i); i = next;
      if (!['text', 'json', 'sarif'].includes(value)) throw new Error(`Invalid --format: ${value}`);
      options.format = value;
    } else if (arg === '--allowlist' || arg.startsWith('--allowlist=')) {
      const [value, next] = takeValue(arg, i); i = next;
      options.allowlist = value;
    } else if (arg === '--fail-on' || arg.startsWith('--fail-on=')) {
      const [value, next] = takeValue(arg, i); i = next;
      if (!['critical', 'high', 'medium', 'low', 'never'].includes(value)) throw new Error(`Invalid --fail-on: ${value}`);
      options.failOn = value;
    } else if (arg.startsWith('-') && arg !== '-') {
      throw new Error(`Unknown option: ${arg}`);
    } else {
      options.files.push(arg);
    }
  }
  return options;
}

function readStdin() {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    process.stdin.on('data', (chunk) => {
      size += chunk.length;
      if (size > MAX_BYTES) {
        reject(new Error('Config from stdin is larger than 5 MB, refusing to read it.'));
        process.stdin.destroy();
        return;
      }
      chunks.push(chunk);
    });
    process.stdin.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    process.stdin.on('error', reject);
  });
}

function readFileLimited(target) {
  const stat = fs.statSync(target);
  if (!stat.isFile()) throw new Error(`${target} is not a regular file`);
  if (stat.size > MAX_BYTES) throw new Error(`${target} is larger than 5 MB, refusing to read it.`);
  return fs.readFileSync(target, 'utf8');
}

function loadAllowlist(target) {
  if (!target) return [];
  const parsed = JSON.parse(readFileLimited(target));
  const entries = Array.isArray(parsed) ? parsed : parsed.allowlist;
  if (!Array.isArray(entries)) {
    throw new Error('Allowlist must be a JSON array, or an object with an "allowlist" array.');
  }
  return entries;
}

function printHuman(result, sourceName) {
  const counts = summarize(result.findings);
  console.log(`mcp-config-audit: ${sourceName}`);
  if (result.findings.length === 0) {
    console.log('No findings. That is not a guarantee the servers are safe, only that none of the known risky shapes were present.');
  } else {
    for (const severity of SEVERITY_ORDER) {
      const group = result.findings.filter((item) => item.severity === severity);
      if (group.length === 0) continue;
      console.log('');
      console.log(`${severity.toUpperCase()} (${group.length})`);
      for (const item of group) {
        console.log(`  [${item.rule}] ${item.server}: ${item.message}`);
        if (item.location) console.log(`    At: ${item.location}  fingerprint: ${item.fingerprint}`);
        console.log(`    Fix: ${item.fix}`);
      }
    }
    console.log('');
    console.log(`Summary: ${counts.critical} critical, ${counts.high} high, ${counts.medium} medium, ${counts.low} low.`);
  }
  if (result.suppressed.length > 0) {
    console.log(`Suppressed by allowlist: ${result.suppressed.length} finding(s). They return when the entry expires.`);
  }
}

async function main(argv) {
  let options;
  try {
    options = parseArgs(argv.slice(2));
  } catch (error) {
    console.error(redactSecrets(error.message));
    console.error(USAGE);
    return 2;
  }
  if (options.help) { console.log(USAGE); return 0; }
  if (options.version) { console.log(pkg.version); return 0; }
  if (options.files.length === 0) { console.error(USAGE); return 2; }
  if (options.files.filter((file) => file === '-').length > 1) {
    console.error('Stdin ("-") can only be used once.');
    return 2;
  }

  let allowlist;
  try {
    allowlist = loadAllowlist(options.allowlist);
  } catch (error) {
    console.error(redactSecrets(`Could not load allowlist: ${error.message}`));
    return 2;
  }

  const results = [];
  for (const target of options.files) {
    let text;
    try {
      text = target === '-' ? await readStdin() : readFileLimited(target);
    } catch (error) {
      console.error(redactSecrets(`Could not read ${target}: ${error.message}`));
      return 2;
    }
    let config;
    try {
      config = JSON.parse(text);
    } catch (error) {
      console.error(redactSecrets(`Could not parse ${target} as JSON: ${error.message}`));
      return 2;
    }
    try {
      results.push({ source: target, ...auditConfigDetailed(config, { allowlist }) });
    } catch (error) {
      console.error(redactSecrets(error.message));
      return 2;
    }
  }

  if (options.format === 'json') {
    const payload = results.length === 1
      ? results[0]
      : { results, summary: summarize(results.flatMap((result) => result.findings)) };
    console.log(redactSecrets(JSON.stringify(payload, null, 2)));
  } else if (options.format === 'sarif') {
    const all = results.flatMap((result) => result.findings.map((item) => ({ ...item, _source: result.source })));
    const sarif = toSarif(all, results[0].source, pkg.version);
    sarif.runs[0].results.forEach((entry, index) => {
      entry.locations[0].physicalLocation.artifactLocation.uri = all[index]._source;
    });
    console.log(redactSecrets(JSON.stringify(sarif, null, 2)));
  } else {
    results.forEach((result, index) => {
      if (index > 0) console.log('');
      printHuman(result, result.source);
    });
  }

  if (options.failOn === 'never') return 0;
  const threshold = SEVERITY_RANK[options.failOn];
  return results.some((result) => result.findings.some((item) => SEVERITY_RANK[item.severity] <= threshold)) ? 1 : 0;
}

main(process.argv).then((code) => {
  process.exitCode = code;
}).catch((error) => {
  console.error(redactSecrets(error && error.message ? error.message : String(error)));
  process.exitCode = 2;
});
