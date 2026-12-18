package cert

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/go-acme/lego/v4/challenge/dns01"
	"github.com/miekg/dns"
)

// One resolver per issuance. Queries run serially; no shared transport state.
type dnsResolver struct {
	servers               []string
	timeout               time.Duration
	tcpOnly, disableCNAME bool
	reported              map[string]bool
	exchange              func(context.Context, string, string, *dns.Msg) (*dns.Msg, error)
}

func newDNSResolver() *dnsResolver {
	d := &dnsResolver{timeout: 10 * time.Second, reported: make(map[string]bool)}
	d.exchange = d.send
	d.tcpOnly, _ = strconv.ParseBool(os.Getenv("LEGO_EXPERIMENTAL_DNS_TCP_ONLY"))
	d.disableCNAME, _ = strconv.ParseBool(os.Getenv("LEGO_DISABLE_CNAME_SUPPORT"))
	if cfg, err := dns.ClientConfigFromFile("/etc/resolv.conf"); err == nil {
		d.servers = dns01.ParseNameservers(cfg.Servers)
	}
	if len(d.servers) == 0 {
		d.servers = []string{"8.8.8.8:53", "8.8.4.4:53"}
	}
	return d
}

func (d *dnsResolver) send(ctx context.Context, network, addr string, m *dns.Msg) (*dns.Msg, error) {
	c := dns.Client{Net: network, Timeout: d.timeout}
	conn, err := c.DialContext(ctx, addr)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	// ExchangeWithConnContext observes deadlines, but not mid-read cancellation.
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	r, _, err := c.ExchangeWithConnContext(ctx, m, conn)
	return r, err
}

func transportFailure(err error) string {
	var ne net.Error
	switch {
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return "cancelled"
	case errors.Is(err, syscall.ECONNREFUSED):
		return "refused"
	case errors.Is(err, syscall.EHOSTUNREACH), errors.Is(err, syscall.ENETUNREACH):
		return "unreachable"
	case errors.As(err, &ne) && ne.Timeout():
		return "timeout"
	default:
		return "error"
	}
}

func (d *dnsResolver) ask(ctx context.Context, addr string, m *dns.Msg) (*dns.Msg, error) {
	if d.tcpOnly {
		return d.exchange(ctx, "tcp", addr, m)
	}
	r, err := d.exchange(ctx, "udp", addr, m)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	reason := "truncated"
	if r == nil || !r.Truncated {
		if err == nil || r != nil {
			return r, err
		}
		reason = transportFailure(err)
		if reason != "timeout" && reason != "refused" && reason != "unreachable" {
			return nil, err
		}
	}
	// Reuse the numeric address and the complete question, including RD and EDNS.
	r, err = d.exchange(ctx, "tcp", addr, m)
	role := "authoritative"
	if m.RecursionDesired {
		role = "recursive"
	}
	result := "response"
	if err != nil {
		result = transportFailure(err)
	}
	summary := fmt.Sprintf("DNS-01: %s UDP %s; TCP retry: %s", role, reason, result)
	if !d.reported[summary] {
		log.Print(summary)
		d.reported[summary] = true
	}
	if err != nil {
		return nil, errors.New(summary)
	}
	return r, nil
}

func (d *dnsResolver) query(ctx context.Context, name string, typ uint16, servers []string, recursive bool) (*dns.Msg, error) {
	m := new(dns.Msg).SetQuestion(name, typ).SetEdns0(4096, false)
	m.RecursionDesired = recursive
	var r *dns.Msg
	err := errors.New("no DNS server")
	for _, addr := range servers {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		r, err = d.ask(ctx, addr, m)
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if err != nil {
			continue
		}
		if r == nil || !r.Response || r.Truncated || len(r.Question) != 1 || r.Question[0] != m.Question[0] {
			err = errors.New("invalid DNS response")
			continue
		}
		if len(r.Answer) > 0 {
			break
		}
	}
	return r, err
}

func (d *dnsResolver) target(ctx context.Context, domain string) (string, string, error) {
	name := "_acme-challenge." + dns.Fqdn(domain)
	for i := 0; !d.disableCNAME; i++ {
		if i >= 50 {
			return "", "", errors.New("DNS-01: CNAME chain too long")
		}
		r, err := d.query(ctx, name, dns.TypeCNAME, d.servers, true)
		if err != nil {
			return "", "", err
		}
		if r.Rcode != dns.RcodeSuccess && r.Rcode != dns.RcodeNameError {
			return "", "", errors.New("DNS-01: CNAME lookup failed")
		}
		next := ""
		for _, rr := range r.Answer {
			if c, ok := rr.(*dns.CNAME); ok && strings.EqualFold(c.Hdr.Name, name) {
				next = c.Target
				break
			}
		}
		if next == "" {
			break
		}
		name = next
	}
	for zone := range dns01.DomainsSeq(name) {
		r, err := d.query(ctx, zone, dns.TypeSOA, d.servers, true)
		if err != nil {
			return "", "", err
		}
		if r.Rcode == dns.RcodeNameError {
			continue
		}
		if r.Rcode != dns.RcodeSuccess {
			break
		}
		for _, rr := range r.Answer {
			if soa, ok := rr.(*dns.SOA); ok && strings.EqualFold(soa.Hdr.Name, zone) {
				return name, zone, nil
			}
		}
	}
	return "", "", errors.New("DNS-01: zone discovery failed")
}

func (d *dnsResolver) propagated(ctx context.Context, name, zone, value string) bool {
	// A recursive cache may still be negative. Only the authoritative answers
	// establish propagation; never follow a new delegation to an unrelated TXT.
	r, err := d.query(ctx, name, dns.TypeTXT, d.servers, true)
	if err != nil {
		return false
	}
	for _, rr := range r.Answer {
		if _, ok := rr.(*dns.CNAME); ok {
			return false
		}
	}
	r, err = d.query(ctx, zone, dns.TypeNS, d.servers, true)
	if err != nil || r.Rcode != dns.RcodeSuccess {
		return false
	}
	found := false
	for _, rr := range r.Answer {
		ns, ok := rr.(*dns.NS)
		if !ok || !strings.EqualFold(ns.Hdr.Name, zone) {
			continue
		}
		if !d.matches(ctx, ns.Ns, name, value) {
			return false
		}
		found = true
	}
	return found
}

// Resolve NS addresses through the same transport policy. An unanswered
// address may have a working sibling, but a negative DNS answer is final
// for this server in this poll.
func (d *dnsResolver) matches(ctx context.Context, ns, name, value string) bool {
	for _, typ := range []uint16{dns.TypeA, dns.TypeAAAA} {
		addresses, err := d.query(ctx, ns, typ, d.servers, true)
		if err != nil || addresses.Rcode != dns.RcodeSuccess {
			continue
		}
		for _, rr := range addresses.Answer {
			if !strings.EqualFold(rr.Header().Name, ns) || rr.Header().Rrtype != typ {
				continue
			}
			var ip net.IP
			switch a := rr.(type) {
			case *dns.A:
				ip = a.A
			case *dns.AAAA:
				ip = a.AAAA
			default:
				continue
			}
			r, err := d.query(ctx, name, dns.TypeTXT, []string{net.JoinHostPort(ip.String(), "53")}, false)
			if err != nil {
				continue
			}
			if !r.Authoritative || r.Rcode != dns.RcodeSuccess {
				return false
			}
			for _, answer := range r.Answer {
				if txt, ok := answer.(*dns.TXT); ok && strings.EqualFold(txt.Hdr.Name, name) && strings.Join(txt.Txt, "") == value {
					return true
				}
			}
			return false
		}
	}
	return false
}
