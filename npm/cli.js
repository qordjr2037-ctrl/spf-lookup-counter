#!/usr/bin/env node
'use strict';
const { countSpf, VERSION } = require('./index.js');

const WEB = 'https://qordjr2037-ctrl.github.io/b2b-free-tools/spf-dkim-dmarc-checker/?ref=npm';

function usage() {
  process.stderr.write(`spf-lookup-counter ${VERSION}: count the DNS lookups an SPF record costs (RFC 7208 limit 10)

usage: npx spf-lookup-counter [options] domain [domain...]

  --json            print JSON
  --limit N         DNS lookup budget to check against (default 10)
  --resolver IP     DNS server, for example 1.1.1.1
  --timeout MS      timeout per DNS query (default 5000)
  -v                also list terms that cost no lookup (ip4, ip6, all)
  --version         print version

exit status: 0 within limits, 2 permerror (too many lookups), 1 other errors
web version: ${WEB}
`);
}

function pad(s, n) { return s.length >= n ? s + ' ' : s + ' '.repeat(n - s.length); }

function printTree(nodes, indent, verbose) {
  for (const n of nodes) {
    if (!verbose && n.subtotal === 0 && !n.note) continue;
    const extra = n.note ? '  (' + n.note + ')' : '';
    const label = indent + n.term;
    if ((n.children && n.children.length) || n.record) {
      console.log(pad(label, 56) + String(n.subtotal).padStart(3) + extra);
      printTree(n.children || [], indent + '  ', verbose);
    } else {
      console.log(pad(label, 56) + String(n.cost).padStart(3) + extra);
    }
  }
}

async function main() {
  const args = process.argv.slice(2);
  const opts = { limit: 10, timeout: 5000 };
  let json = false, verbose = false;
  const domains = [];
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    const val = () => { const [k, v] = a.split('='); return v !== undefined ? v : args[++i]; };
    if (a === '--json' || a === '-json') json = true;
    else if (a === '-v' || a === '--verbose') verbose = true;
    else if (a === '--version' || a === '-version') { console.log(VERSION); return 0; }
    else if (a === '-h' || a === '--help') { usage(); return 0; }
    else if (a.startsWith('--limit') || a.startsWith('-limit')) opts.limit = parseInt(val(), 10);
    else if (a.startsWith('--resolver') || a.startsWith('-resolver')) opts.resolver = val();
    else if (a.startsWith('--timeout') || a.startsWith('-timeout')) opts.timeout = parseInt(val(), 10);
    else if (a.startsWith('-')) { usage(); return 1; }
    else domains.push(...a.split(',').map(s => s.trim()).filter(Boolean));
  }
  if (!domains.length || !(opts.limit > 0)) { usage(); return 1; }
  let code = 0;
  const all = [];
  for (const d of domains) {
    const res = await countSpf(d, opts);
    all.push(res);
    if (res.status === 'permerror') code = 2;
    else if (res.status !== 'ok' && code === 0) code = 1;
    if (json) continue;
    if (res.record) { console.log(res.domain + '\n  ' + res.record + '\n'); printTree(res.tree, '  ', verbose); } else console.log(res.domain);
    console.log(`\n  DNS lookups: ${res.lookups} / ${res.limit}\n  void lookups: ${res.void_lookups} / 2\n  status: ${res.status}`);
    for (const e of res.errors) console.log('  error: ' + e);
    for (const w of res.warnings) console.log('  warning: ' + w);
    console.log('');
  }
  if (json) console.log(JSON.stringify(all.length === 1 ? all[0] : all, null, 2));
  else if (code !== 0) console.log('Fix steps per provider: ' + WEB);
  return code;
}

main().then(c => { process.exitCode = c; }, e => { console.error(e && e.message || e); process.exitCode = 1; });
