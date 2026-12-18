package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"strings"
	"time"
)

const version = "1.0.0"

type Node struct {
	Term     string  `json:"term"`
	Target   string  `json:"target,omitempty"`
	Record   string  `json:"record,omitempty"`
	Cost     int     `json:"cost"`
	Subtotal int     `json:"subtotal"`
	Void     bool    `json:"void,omitempty"`
	Note     string  `json:"note,omitempty"`
	Children []*Node `json:"children,omitempty"`
}

type Result struct {
	Domain      string   `json:"domain"`
	Record      string   `json:"record"`
	Lookups     int      `json:"lookups"`
	Limit       int      `json:"limit"`
	VoidLookups int      `json:"void_lookups"`
	VoidLimit   int      `json:"void_limit"`
	Status      string   `json:"status"`
	Errors      []string `json:"errors,omitempty"`
	Warnings    []string `json:"warnings,omitempty"`
	Tree        []*Node  `json:"tree"`
}

type counter struct {
	r       *net.Resolver
	timeout time.Duration
	void    int
	errs    []string
	warns   []string
}

func (c *counter) ctx() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), c.timeout)
}

func notFound(err error) bool {
	var de *net.DNSError
	return errors.As(err, &de) && de.IsNotFound
}

func (c *counter) spf(domain string) (string, error) {
	ctx, cancel := c.ctx()
	defer cancel()
	txts, err := c.r.LookupTXT(ctx, domain)
	if err != nil {
		if notFound(err) {
			c.void++
			return "", fmt.Errorf("%s: no TXT records (void lookup)", domain)
		}
		return "", fmt.Errorf("%s: %v", domain, err)
	}
	var found []string
	for _, t := range txts {
		l := strings.ToLower(strings.TrimSpace(t))
		if l == "v=spf1" || strings.HasPrefix(l, "v=spf1 ") {
			found = append(found, strings.TrimSpace(t))
		}
	}
	switch len(found) {
	case 0:
		return "", fmt.Errorf("%s: no SPF record", domain)
	case 1:
		return found[0], nil
	default:
		return found[0], fmt.Errorf("%s: %d SPF records published (permerror)", domain, len(found))
	}
}

func (c *counter) host(name string) bool {
	ctx, cancel := c.ctx()
	defer cancel()
	addrs, err := c.r.LookupHost(ctx, name)
	if (err != nil && notFound(err)) || (err == nil && len(addrs) == 0) {
		c.void++
		return false
	}
	return true
}

func (c *counter) mx(name string) (int, bool) {
	ctx, cancel := c.ctx()
	defer cancel()
	recs, err := c.r.LookupMX(ctx, name)
	if (err != nil && notFound(err)) || (err == nil && len(recs) == 0) {
		c.void++
		return 0, false
	}
	return len(recs), true
}

func split(term string) (name, arg string) {
	t := strings.TrimLeft(term, "+-~?")
	if i := strings.IndexAny(t, ":="); i >= 0 {
		name, arg = strings.ToLower(t[:i]), t[i+1:]
	} else {
		name = strings.ToLower(t)
		if j := strings.Index(name, "/"); j >= 0 {
			name = name[:j]
		}
	}
	if k := strings.Index(arg, "/"); k >= 0 && name != "exp" {
		arg = arg[:k]
	}
	return
}

func (c *counter) walk(domain, record string, path map[string]bool, depth int) ([]*Node, int) {
	var nodes []*Node
	total := 0
	terms := strings.Fields(record)
	for _, term := range terms[1:] {
		name, arg := split(term)
		n := &Node{Term: term}
		target := arg
		if target == "" {
			target = domain
		}
		macro := strings.Contains(arg, "%")
		switch name {
		case "include", "redirect":
			n.Cost = 1
			n.Target = arg
			if macro {
				n.Note = "macro, not expanded"
				break
			}
			key := strings.ToLower(strings.TrimSuffix(arg, "."))
			if path[key] || depth > 20 {
				c.errs = append(c.errs, fmt.Sprintf("%s: include loop", arg))
				n.Note = "loop"
				break
			}
			rec, err := c.spf(arg)
			if err != nil {
				c.errs = append(c.errs, err.Error())
				n.Note = err.Error()
				if strings.Contains(err.Error(), "void") {
					n.Void = true
				}
				if rec == "" {
					break
				}
			}
			n.Record = rec
			path[key] = true
			n.Children, n.Subtotal = c.walk(arg, rec, path, depth+1)
			delete(path, key)
		case "a":
			n.Cost = 1
			n.Target = target
			if macro {
				n.Note = "macro, not expanded"
			} else if !c.host(target) {
				n.Void = true
				n.Note = "no A/AAAA record (void lookup)"
			}
		case "mx":
			n.Cost = 1
			n.Target = target
			if macro {
				n.Note = "macro, not expanded"
			} else if cnt, ok := c.mx(target); !ok {
				n.Void = true
				n.Note = "no MX record (void lookup)"
			} else {
				n.Note = fmt.Sprintf("%d MX hosts", cnt)
				if cnt > 10 {
					c.errs = append(c.errs, fmt.Sprintf("%s: %d MX hosts, limit is 10 (permerror)", target, cnt))
				}
			}
		case "ptr":
			n.Cost = 1
			n.Target = target
			n.Note = "ptr is deprecated (RFC 7208 5.5)"
			c.warns = append(c.warns, "ptr mechanism used in "+domain)
		case "exists":
			n.Cost = 1
			n.Target = arg
			if macro {
				n.Note = "macro, not expanded"
			}
		case "all":
			if strings.HasPrefix(term, "+") || term == "all" {
				c.warns = append(c.warns, "+all in "+domain+" authorizes every server on the internet")
			}
		}
		n.Subtotal += n.Cost
		total += n.Subtotal
		nodes = append(nodes, n)
	}
	return nodes, total
}

func run(domain string, c *counter, limit int) *Result {
	domain = strings.TrimSuffix(strings.TrimSpace(domain), ".")
	res := &Result{Domain: domain, Limit: limit, VoidLimit: 2}
	rec, err := c.spf(domain)
	if err != nil {
		c.errs = append(c.errs, err.Error())
	}
	res.Record = rec
	if rec != "" {
		res.Tree, res.Lookups = c.walk(domain, rec, map[string]bool{strings.ToLower(domain): true}, 0)
	}
	res.VoidLookups = c.void
	res.Errors = c.errs
	res.Warnings = c.warns
	switch {
	case rec == "":
		res.Status = "none"
	case res.Lookups > limit:
		res.Status = "permerror"
		res.Errors = append(res.Errors, fmt.Sprintf("%d DNS lookups, limit is %d (permerror)", res.Lookups, limit))
	case res.VoidLookups > 2:
		res.Status = "permerror"
		res.Errors = append(res.Errors, fmt.Sprintf("%d void lookups, limit is 2 (permerror)", res.VoidLookups))
	case len(c.errs) > 0:
		res.Status = "error"
	default:
		res.Status = "ok"
	}
	return res
}

func printTree(nodes []*Node, indent string, verbose bool) {
	for _, n := range nodes {
		if !verbose && n.Subtotal == 0 && n.Note == "" {
			continue
		}
		label := indent + n.Term
		extra := ""
		if n.Note != "" {
			extra = "  (" + n.Note + ")"
		}
		if len(n.Children) > 0 || n.Record != "" {
			fmt.Printf("%-56s %3d%s\n", label, n.Subtotal, extra)
			printTree(n.Children, indent+"  ", verbose)
		} else {
			fmt.Printf("%-56s %3d%s\n", label, n.Cost, extra)
		}
	}
}

func main() {
	asJSON := flag.Bool("json", false, "print JSON")
	limit := flag.Int("limit", 10, "DNS lookup limit to check against")
	resolver := flag.String("resolver", "", "DNS server host:port, for example 1.1.1.1:53")
	timeout := flag.Duration("timeout", 5*time.Second, "timeout per DNS query")
	showVersion := flag.Bool("version", false, "print version")
	verbose := flag.Bool("v", false, "also list terms that cost no lookup (ip4, ip6, all)")
	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "spf-lookup-counter %s: count the DNS lookups an SPF record costs (RFC 7208 limit 10)\n\nusage: spf-lookup-counter [flags] domain [domain...]\n\n", version)
		flag.PrintDefaults()
		fmt.Fprintln(os.Stderr, "\nexit status: 0 within limits, 2 permerror (too many lookups), 1 other errors\nweb version: https://qordjr2037-ctrl.github.io/b2b-free-tools/spf-dkim-dmarc-checker/")
	}
	flag.Parse()
	if *showVersion {
		fmt.Println(version)
		return
	}
	if flag.NArg() == 0 {
		flag.Usage()
		os.Exit(1)
	}
	r := &net.Resolver{}
	if *resolver != "" {
		srv := *resolver
		if !strings.Contains(srv, ":") {
			srv += ":53"
		}
		r = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			d := net.Dialer{}
			return d.DialContext(ctx, network, srv)
		}}
	}
	code := 0
	var all []*Result
	for _, d := range flag.Args() {
		res := run(d, &counter{r: r, timeout: *timeout}, *limit)
		all = append(all, res)
		if res.Status == "permerror" {
			code = 2
		} else if res.Status != "ok" && code == 0 {
			code = 1
		}
		if *asJSON {
			continue
		}
		fmt.Printf("%s\n  %s\n\n", res.Domain, res.Record)
		printTree(res.Tree, "  ", *verbose)
		fmt.Printf("\n  DNS lookups: %d / %d\n  void lookups: %d / 2\n  status: %s\n", res.Lookups, res.Limit, res.VoidLookups, res.Status)
		for _, e := range res.Errors {
			fmt.Println("  error: " + e)
		}
		for _, w := range res.Warnings {
			fmt.Println("  warning: " + w)
		}
		fmt.Println()
	}
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if len(all) == 1 {
			enc.Encode(all[0])
		} else {
			enc.Encode(all)
		}
	}
	os.Exit(code)
}
