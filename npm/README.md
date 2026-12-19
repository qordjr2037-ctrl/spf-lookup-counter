# spf-lookup-counter

Count the DNS lookups your SPF record really costs, before receivers return `permerror`.

RFC 7208 section 4.6.4 allows at most **10 DNS-querying terms** (`include`, `a`, `mx`, `ptr`, `exists`, `redirect`) across the whole evaluation, nested includes included, and at most **2 void lookups**. Past either limit, SPF fails with `permerror` and DMARC treats the message as unaligned. Most SPF problems in Microsoft 365, Google Workspace and helpdesk setups come from stacking a few vendor includes that each hide 4 to 6 extra lookups.

`spf-lookup-counter` walks the record recursively and prints the cost of every branch.

## Install

```
npx spf-lookup-counter example.com
```

or `npm install -g spf-lookup-counter`. Node 18+, no dependencies. A Go binary and a GitHub Action live in the [same repository](https://github.com/qordjr2037-ctrl/spf-lookup-counter).

No install? Use the browser version: [SPF, DKIM and DMARC checker](https://qordjr2037-ctrl.github.io/b2b-free-tools/spf-dkim-dmarc-checker/?ref=npm).

## Use

```
$ npx spf-lookup-counter mailgun.org
mailgun.org
  v=spf1 include:_spf.mailgun.org include:_spf.eu.mailgun.org -all

  include:_spf.mailgun.org                                 3
    include:_spf1.mailgun.org                              1
    include:_spf2.mailgun.org                              1
  include:_spf.eu.mailgun.org                              1

  DNS lookups: 4 / 10
  void lookups: 0 / 2
  status: ok
```

Flags:

| flag | meaning |
|---|---|
| `--json` | machine-readable output (tree, totals, errors, warnings) |
| `--limit N` | check against a lower budget, for example `--limit 8` to keep room for a new vendor |
| `--resolver 1.1.1.1` | query a specific DNS server instead of the system resolver |
| `-v` | also list terms that cost nothing (`ip4`, `ip6`, `all`) |

Exit status is `0` within limits, `2` on permerror (too many lookups or void lookups), `1` on other errors, so it can gate a CI job or a DNS change review:

```
npx spf-lookup-counter --limit 9 example.com || echo "SPF budget exceeded"
```

## What each provider include costs (measured 2026-12-19)

Cost of adding the include to your record = 1 for the include itself + the lookups inside it.

| provider | include | cost |
|---|---|---|
| Microsoft 365 | `spf.protection.outlook.com` | 1 |
| Google Workspace | `_spf.google.com` | 1 |
| Amazon SES | `amazonses.com` | 1 |
| Mailchimp / Mandrill | `servers.mcsv.net` | 1 |
| Postmark | `spf.mtasv.net` | 1 |
| Brevo | `spf.brevo.com` | 1 |
| Fastmail | `spf.messagingengine.com` | 1 |
| Zendesk | `mail.zendesk.com` | 1 |
| SendGrid | `sendgrid.net` | 2 |
| Salesforce | `_spf.salesforce.com` | 2 |
| Proton Mail | `_spf.protonmail.ch` | 2 |
| Mailgun | `mailgun.org` | 5 |
| Zoho Mail | `zoho.com` | 6 |
| Freshdesk | `email.freshdesk.com` | 7 |

Vendors change their records; rerun the tool before you rely on a number. Record values and DKIM/DMARC settings per provider: [SPF, DKIM and DMARC records by email provider](https://qordjr2037-ctrl.github.io/b2b-free-tools/spf-dkim-dmarc/).

## API

```js
const { countSpf } = require('spf-lookup-counter');
const r = await countSpf('example.com', { limit: 10, resolver: '1.1.1.1' });
console.log(r.lookups, r.void_lookups, r.status); // tree, errors, warnings too
```

## Fixing a record over the limit

1. Remove includes for services you no longer send from (old CRMs and helpdesks are the usual leftovers).
2. Move bulk and marketing senders to a subdomain such as `mail.example.com` with its own SPF record; each hostname gets its own 10-lookup budget.
3. Replace an include with the provider's published `ip4`/`ip6` ranges only if the provider documents them as stable.
4. Drop `ptr` (deprecated) and `a`/`mx` terms that duplicate an include.

Need the whole sending setup fixed and monitored (SPF, DKIM, DMARC reports, bounce handling)? See [MailWorks](https://4eok.185.8.106.224.sslip.io/h/L107?utm_source=npm).

## License

MIT

## MCP server (for Claude, Cursor, VS Code agents)

```json
{ "mcpServers": { "spf-lookup-counter": { "command": "npx", "args": ["-y", "-p", "spf-lookup-counter", "spf-lookup-counter-mcp"] } } }
```

Tools: `count_spf_lookups` (domains, limit, resolver) and `check_dmarc` (domain). Listed in the MCP Registry as `io.github.qordjr2037-ctrl/spf-lookup-counter`.
