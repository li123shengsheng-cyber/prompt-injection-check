#!/usr/bin/env node
'use strict';
const { check, checkText, formatReport } = require('../src/index');
const args = process.argv.slice(2);
const json = args.includes('--json');
const minArg = args.find((a) => a.startsWith('--min-score='));
const minScore = minArg ? Number(minArg.split('=')[1]) : 90;
const textArg = args.find((a) => a.startsWith('--text='));
const textIdx = args.indexOf('--text');
try {
  let r;
  if (textArg) r = checkText(textArg.slice('--text='.length));
  else if (textIdx !== -1 && args[textIdx + 1]) r = checkText(args[textIdx + 1]);
  else {
    const target = args.find((a) => !a.startsWith('--')) || '.';
    r = check(target);
  }
  if (json) console.log(JSON.stringify(r, null, 2));
  else console.log(formatReport(r));
  process.exit(r.score >= minScore ? 0 : 1);
} catch (e) {
  console.error('prompt-injection-check: ' + e.message);
  process.exit(2);
}
