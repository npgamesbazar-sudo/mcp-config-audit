#!/usr/bin/env node
'use strict';

// Embeds lib/audit.js into docs/index.html so the browser demo runs the
// exact same rule engine as the CLI. Run after changing lib/audit.js:
//   node scripts/sync-demo.js

const fs = require('node:fs');
const path = require('node:path');

const root = path.join(__dirname, '..');
const lib = fs.readFileSync(path.join(root, 'lib', 'audit.js'), 'utf8');
const demoPath = path.join(root, 'docs', 'index.html');
const demo = fs.readFileSync(demoPath, 'utf8');

const startMarker = '/* Rule engine: identical to lib/audit.js in the repository. */';
const endMarker = '\n</script>\n<script>\n(function () {';
const start = demo.indexOf(startMarker);
const end = demo.indexOf(endMarker);
if (start === -1 || end === -1 || end <= start) {
  console.error('Could not find the rule engine block in docs/index.html');
  process.exitCode = 1;
} else {
  const next = demo.slice(0, start + startMarker.length) + '\n' + lib + demo.slice(end);
  fs.writeFileSync(demoPath, next);
  console.log('docs/index.html rule engine synced from lib/audit.js');
}
