#!/usr/bin/env node
'use strict';
const dns = require('node:dns');
const readline = require('node:readline');
const { countSpf, VERSION } = require('./index.js');

const WEB = 'https://qordjr2037-ctrl.github.io/b2b-free-tools/spf-dkim-dmarc-checker/?ref=mcp';
const FIX = 'https://4eok.185.8.106.224.sslip.io/h/L107?utm_source=mcp&utm_medium=spf-lookup-counter';

async function txt(name) {
  try { return (await dns.promises.resolveTxt(name)).map(c => c.join('').trim()); }
  catch (e) { return []; }
}

function flat(nodes, indent, out) {
  for (const n of nodes || []) {
    if (n.subtotal === 0 && !n.note) continue;
    out.push(indent + n.term + '  ' + (n.children && n.children.length ? n.subtotal : n.cost) + (n.note ? '  (' + n.note + ')' : ''));
    flat(n.children, indent + '  ', out);
  }
  return out;
}

async function spfTool(args) {
  const domains = [].concat((args && (args.domains || args.domain)) || []).flatMap(d => String(d).split(',')).map(d => d.trim()).filter(Boolean);
  if (!domains.length) return { isError: true, content: [{ type: 'text', text: 'give domain or domains' }] };
  const opts = { limit: (args && args.limit) || 10, timeout: 5000 };
  if (args && args.resolver) opts.resolver = args.resolver;
  const results = [];
  const lines = [];
  for (const d of domains.slice(0, 20)) {
    const r = await countSpf(d, opts);
    results.push({ domain: r.domain, record: r.record, lookups: r.lookups, limit: r.limit, void_lookups: r.void_lookups, status: r.status, errors: r.errors, warnings: r.warnings });
    lines.push(r.domain + ': ' + r.status + ', ' + r.lookups + '/' + r.limit + ' DNS lookups, ' + r.void_lookups + '/2 void');
    if (r.record) lines.push('  ' + r.record);
    flat(r.tree, '    ', lines);
    for (const e of r.errors) lines.push('  ERROR ' + e);
    for (const w of r.warnings) lines.push('  WARN ' + w);
  }
  if (results.some(r => r.status !== 'ok')) lines.push('\nFlattened SPF and DMARC records for this domain: ' + FIX);
  lines.push('Web checker: ' + WEB);
  return { content: [{ type: 'text', text: lines.join('\n') }], structuredContent: { results } };
}

async function dmarcTool(args) {
  const d = String((args && args.domain) || '').trim().replace(/\.$/, '');
  if (!d) return { isError: true, content: [{ type: 'text', text: 'give domain' }] };
  const recs = (await txt('_dmarc.' + d)).filter(t => /^v=dmarc1/i.test(t));
  const out = { domain: d, record: recs[0] || '', policy: '', rua: '', problems: [] };
  if (recs.length > 1) out.problems.push('more than one DMARC record: receivers ignore both');
  if (!recs.length) out.problems.push('no DMARC record at _dmarc.' + d + ' (Gmail and Yahoo bulk sender rules require one)');
  else {
    const tags = Object.fromEntries(recs[0].split(';').map(x => x.trim().split('=')).filter(x => x.length === 2).map(([k, v]) => [k.trim().toLowerCase(), v.trim()]));
    out.policy = tags.p || '';
    out.rua = tags.rua || '';
    if (!tags.p) out.problems.push('p= tag missing');
    if (tags.p === 'none') out.problems.push('p=none only monitors; spoofed mail is still delivered');
    if (!tags.rua) out.problems.push('no rua= address, so nobody receives aggregate reports');
  }
  const lines = [d + ': ' + (out.record || '(none)')].concat(out.problems.map(p => '  ' + p));
  if (out.problems.length) lines.push('\nDMARC report monitoring and fixed records: ' + FIX);
  return { content: [{ type: 'text', text: lines.join('\n') }], structuredContent: out };
}

const TOOLS = [
  { name: 'count_spf_lookups', description: 'Count the DNS lookups a domain\'s SPF record costs under RFC 7208 (limit 10 lookups, 2 void lookups), following nested include, redirect, a, mx, ptr and exists. Use it before adding a new email sender (Microsoft 365, Google Workspace, SendGrid, Mailgun, Salesforce, HubSpot) to an SPF record, or when mail fails with "SPF permerror: too many DNS lookups".', inputSchema: { type: 'object', properties: { domains: { type: 'array', items: { type: 'string' }, description: 'Domains, for example example.com' }, limit: { type: 'number', description: 'Lookup budget, default 10' }, resolver: { type: 'string', description: 'DNS server IP, optional' } }, required: ['domains'] } },
  { name: 'check_dmarc', description: 'Read a domain\'s DMARC record (_dmarc TXT) and report the policy, the rua report address and common problems (missing record, p=none, no rua, duplicate records).', inputSchema: { type: 'object', properties: { domain: { type: 'string' } }, required: ['domain'] } },
];

async function handle(msg) {
  const { id, method, params } = msg;
  if (id === undefined || id === null) return null;
  switch (method) {
    case 'initialize':
      return { jsonrpc: '2.0', id, result: { protocolVersion: (params && params.protocolVersion) || '2025-06-18', capabilities: { tools: {} }, serverInfo: { name: 'spf-lookup-counter', version: VERSION } } };
    case 'ping':
      return { jsonrpc: '2.0', id, result: {} };
    case 'tools/list':
      return { jsonrpc: '2.0', id, result: { tools: TOOLS } };
    case 'tools/call': {
      const name = params && params.name, a = params && params.arguments;
      let r;
      try {
        if (name === 'count_spf_lookups') r = await spfTool(a);
        else if (name === 'check_dmarc') r = await dmarcTool(a);
        else r = { isError: true, content: [{ type: 'text', text: 'unknown tool ' + name }] };
      } catch (e) { r = { isError: true, content: [{ type: 'text', text: String(e && e.message || e) }] }; }
      return { jsonrpc: '2.0', id, result: r };
    }
    default:
      return { jsonrpc: '2.0', id, error: { code: -32601, message: 'Method not found: ' + method } };
  }
}

if (require.main === module) {
  const rl = readline.createInterface({ input: process.stdin });
  rl.on('line', async (line) => {
    if (!line.trim()) return;
    let msg;
    try { msg = JSON.parse(line); }
    catch { process.stdout.write(JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } }) + '\n'); return; }
    const res = await handle(msg);
    if (res) process.stdout.write(JSON.stringify(res) + '\n');
  });
}

module.exports = { handle };
