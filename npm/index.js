'use strict';
const dns = require('node:dns');

const VERSION = '1.1.0';
const NOT_FOUND = new Set(['ENOTFOUND', 'ENODATA', 'NXDOMAIN', 'ENONAME']);

function withTimeout(p, ms, what) {
  let t;
  return Promise.race([
    p,
    new Promise((_, rej) => { t = setTimeout(() => rej(new Error(what + ': timeout')), ms); }),
  ]).finally(() => clearTimeout(t));
}

function split(term) {
  const t = term.replace(/^[+\-~?]+/, '');
  let name, arg = '';
  const i = t.search(/[:=]/);
  if (i >= 0) { name = t.slice(0, i).toLowerCase(); arg = t.slice(i + 1); }
  else { name = t.toLowerCase(); const j = name.indexOf('/'); if (j >= 0) name = name.slice(0, j); }
  const k = arg.indexOf('/');
  if (k >= 0 && name !== 'exp') arg = arg.slice(0, k);
  return [name, arg];
}

class Counter {
  constructor(opts) {
    this.r = new dns.promises.Resolver({ timeout: opts.timeout || 5000, tries: 2 });
    if (opts.resolver) this.r.setServers([].concat(opts.resolver));
    this.timeout = (opts.timeout || 5000) * 3;
    this.void = 0;
    this.errs = [];
    this.warns = [];
  }

  async spf(domain) {
    let txts;
    try {
      txts = await withTimeout(this.r.resolveTxt(domain), this.timeout, domain);
    } catch (e) {
      if (NOT_FOUND.has(e.code)) { this.void++; return ['', domain + ': no TXT records (void lookup)']; }
      return ['', domain + ': ' + (e.code || e.message)];
    }
    const found = txts.map(c => c.join('').trim()).filter(t => { const l = t.toLowerCase(); return l === 'v=spf1' || l.startsWith('v=spf1 '); });
    if (found.length === 0) return ['', domain + ': no SPF record'];
    if (found.length > 1) return [found[0], domain + ': ' + found.length + ' SPF records published (permerror)'];
    return [found[0], null];
  }

  async host(name) {
    const tryRes = async fn => {
      try { const a = await withTimeout(fn.call(this.r, name), this.timeout, name); return a.length > 0 ? 1 : 0; }
      catch (e) { return NOT_FOUND.has(e.code) ? 0 : -1; }
    };
    const [a, aaaa] = await Promise.all([tryRes(this.r.resolve4), tryRes(this.r.resolve6)]);
    if (a === 1 || aaaa === 1) return true;
    if (a === 0 && aaaa === 0) { this.void++; return false; }
    return true;
  }

  async mx(name) {
    try {
      const recs = await withTimeout(this.r.resolveMx(name), this.timeout, name);
      if (!recs.length) { this.void++; return [0, false]; }
      return [recs.length, true];
    } catch (e) {
      if (NOT_FOUND.has(e.code)) { this.void++; return [0, false]; }
      return [0, true];
    }
  }

  async walk(domain, record, path, depth) {
    const nodes = [];
    let total = 0;
    const terms = record.split(/\s+/).filter(Boolean).slice(1);
    for (const term of terms) {
      const [name, arg] = split(term);
      const n = { term, cost: 0, subtotal: 0 };
      const target = arg || domain;
      const macro = arg.includes('%');
      if (name === 'include' || name === 'redirect') {
        n.cost = 1; n.target = arg;
        const key = arg.replace(/\.$/, '').toLowerCase();
        if (macro) n.note = 'macro, not expanded';
        else if (path.has(key) || depth > 20) { this.errs.push(arg + ': include loop'); n.note = 'loop'; }
        else {
          const [rec, err] = await this.spf(arg);
          if (err) { this.errs.push(err); n.note = err; if (err.includes('void')) n.void = true; }
          if (rec) {
            n.record = rec;
            path.add(key);
            const [kids, sub] = await this.walk(arg, rec, path, depth + 1);
            path.delete(key);
            n.children = kids; n.subtotal = sub;
          }
        }
      } else if (name === 'a') {
        n.cost = 1; n.target = target;
        if (macro) n.note = 'macro, not expanded';
        else if (!(await this.host(target))) { n.void = true; n.note = 'no A/AAAA record (void lookup)'; }
      } else if (name === 'mx') {
        n.cost = 1; n.target = target;
        if (macro) n.note = 'macro, not expanded';
        else {
          const [cnt, ok] = await this.mx(target);
          if (!ok) { n.void = true; n.note = 'no MX record (void lookup)'; }
          else {
            n.note = cnt + ' MX hosts';
            if (cnt > 10) this.errs.push(target + ': ' + cnt + ' MX hosts, limit is 10 (permerror)');
          }
        }
      } else if (name === 'ptr') {
        n.cost = 1; n.target = target; n.note = 'ptr is deprecated (RFC 7208 5.5)';
        this.warns.push('ptr mechanism used in ' + domain);
      } else if (name === 'exists') {
        n.cost = 1; n.target = arg;
        if (macro) n.note = 'macro, not expanded';
      } else if (name === 'all') {
        if (term.startsWith('+') || term === 'all') this.warns.push('+all in ' + domain + ' authorizes every server on the internet');
      }
      n.subtotal += n.cost;
      total += n.subtotal;
      nodes.push(n);
    }
    return [nodes, total];
  }
}

async function countSpf(domain, opts = {}) {
  const limit = opts.limit || 10;
  const c = new Counter(opts);
  domain = String(domain).trim().replace(/\.$/, '');
  const res = { domain, record: '', lookups: 0, limit, void_lookups: 0, void_limit: 2, status: '', errors: [], warnings: [], tree: [] };
  const [rec, err] = await c.spf(domain);
  if (err) c.errs.push(err);
  res.record = rec;
  if (rec) [res.tree, res.lookups] = await c.walk(domain, rec, new Set([domain.toLowerCase()]), 0);
  res.void_lookups = c.void;
  res.errors = c.errs;
  res.warnings = c.warns;
  if (!rec) res.status = 'none';
  else if (res.lookups > limit) { res.status = 'permerror'; res.errors.push(res.lookups + ' DNS lookups, limit is ' + limit + ' (permerror)'); }
  else if (res.void_lookups > 2) { res.status = 'permerror'; res.errors.push(res.void_lookups + ' void lookups, limit is 2 (permerror)'); }
  else if (c.errs.length) res.status = 'error';
  else res.status = 'ok';
  return res;
}

module.exports = { countSpf, VERSION };
