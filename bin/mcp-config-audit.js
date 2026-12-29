#!/usr/bin/env node
'use strict';

const fs = require('node:fs');
const { auditConfig, summarize, SEVERITY_ORDER } = require('../lib/audit');

const USAGE = `Usage: mcp-config-audit <config.json> [--json]
       mcp-config-audit - [--json]        read config from stdin

Audits an MCP client config (Claude Desktop, Cursor, VS Code style JSON
with an "mcpServers" object) for security risks before you run it.

Exit codes: 0 = no critical/high findings, 1 = critical/high findings,
2 = could not read or parse the config.`;

function readStdin() {
  return new Promise((resolve, reject) => {
    let data = '';
    process.stdin.setEncoding('utf8');
    process.stdin.on('data', (chunk) => { data += chunk; });
    process.stdin.on('end', () => resolve(data));
    process.stdin.on('error', reject);
  });
}

function printHuman(findings, sourceName) {
  const counts = summarize(findings);
  console.log(`mcp-config-audit: ${sourceName}`);
  if (findings.length === 0) {
    console.log('No findings. That is not a guarantee the servers are safe, only that none of the known risky shapes were present.');
    return;
  }
  for (const severity of SEVERITY_ORDER) {
    const group = findings.filter((item) => item.severity === severity);
    if (group.length === 0) continue;
    console.log('');
    console.log(`${severity.toUpperCase()} (${group.length})`);
    for (const item of group) {
      console.log(`  [${item.rule}] ${item.server}: ${item.message}`);
      console.log(`    Fix: ${item.fix}`);
    }
  }
  console.log('');
  console.log(
    `Summary: ${counts.critical} critical, ${counts.high} high, ` +
    `${counts.medium} medium, ${counts.low} low.`);
}

async function main(argv) {
  const args = argv.slice(2);
  const json = args.includes('--json');
  const positional = args.filter((arg) => !arg.startsWith('--'));

  if (args.includes('--help') || args.includes('-h') || positional.length !== 1) {
    console.log(USAGE);
    return positional.length === 1 || args.includes('--help') || args.includes('-h') ? 0 : 2;
  }

  const target = positional[0];
  let text;
  try {
    text = target === '-' ? await readStdin() : fs.readFileSync(target, 'utf8');
  } catch (error) {
    console.error(`Could not read ${target}: ${error.message}`);
    return 2;
  }

  let config;
  try {
    config = JSON.parse(text);
  } catch (error) {
    console.error(`Could not parse ${target} as JSON: ${error.message}`);
    return 2;
  }

  let findings;
  try {
    findings = auditConfig(config);
  } catch (error) {
    console.error(error.message);
    return 2;
  }

  if (json) {
    console.log(JSON.stringify({ source: target, summary: summarize(findings), findings }, null, 2));
  } else {
    printHuman(findings, target);
  }

  const counts = summarize(findings);
  return counts.critical + counts.high > 0 ? 1 : 0;
}

main(process.argv).then((code) => {
  process.exitCode = code;
});
