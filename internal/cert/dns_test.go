package cert

import (
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func serveDNS(t *testing.T, address string, handler dns.HandlerFunc) string {
	t.Helper()
	ln, err := net.Listen("tcp4", address)
	if err != nil {
		t.Fatal(err)
	}
	pc, err := net.ListenPacket("udp4", ln.Addr().String())
	if err != nil {
		ln.Close()
		t.Fatal(err)
	}
	for _, s := range []*dns.Server{{Listener: ln}, {PacketConn: pc}} {
		ready := make(chan struct{})
		s.Handler = handler
		s.NotifyStartedFunc = func() { close(ready) }
		go func() {
			if err := s.ActivateAndServe(); err != nil {
				t.Error(err)
			}
		}()
		<-ready
		t.Cleanup(func() { s.Shutdown() })
	}
	return ln.Addr().String()
}

func TestDNSTransport(t *testing.T) {
	for _, tc := range []struct {
		name             string
		code             int
		truncated, force bool
		udp, tcp         error
		want             string
		fail             bool
	}{
		{name: "complete", want: "udp"}, {name: "absent", code: 3, want: "udp"}, {name: "servfail", code: 2, want: "udp"}, {name: "refused response", code: 5, want: "udp"},
		{name: "truncated", truncated: true, want: "udp,tcp"}, {name: "forced", force: true, want: "tcp"},
		{name: "refused connection", udp: syscall.ECONNREFUSED, want: "udp,tcp"}, {name: "no route", udp: syscall.EHOSTUNREACH, want: "udp,tcp"},
		{name: "network", udp: syscall.ENETUNREACH, want: "udp,tcp"}, {name: "malformed", udp: dns.ErrBuf, want: "udp", fail: true},
		{name: "cancelled", udp: context.Canceled, want: "udp", fail: true}, {name: "expired", udp: context.DeadlineExceeded, want: "udp", fail: true},
		{name: "both", udp: syscall.ETIMEDOUT, tcp: syscall.ECONNREFUSED, want: "udp,tcp", fail: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("LEGO_EXPERIMENTAL_DNS_TCP_ONLY", fmt.Sprint(tc.force))
			d := newDNSResolver()
			var calls []string
			d.exchange = func(ctx context.Context, network, addr string, m *dns.Msg) (*dns.Msg, error) {
				calls = append(calls, network)
				if addr != "[::1]:53" || !m.RecursionDesired || m.Question[0].Qtype != dns.TypeSOA || m.Question[0].Name != "example.org." {
					t.Fatal("changed query")
				}
				r := new(dns.Msg).SetReply(m)
				r.Rcode = tc.code
				if network == "udp" {
					if tc.udp != nil {
						return nil, fmt.Errorf("private: %w", tc.udp)
					}
					r.Truncated = tc.truncated
				} else if tc.tcp != nil {
					return nil, tc.tcp
				}
				return r, nil
			}
			r, err := d.query(t.Context(), "example.org.", dns.TypeSOA, []string{"[::1]:53"}, true)
			if strings.Join(calls, ",") != tc.want || (err != nil) != tc.fail || err == nil && r.Rcode != tc.code {
				t.Fatalf("calls %v, err %v", calls, err)
			}
			if tc.tcp != nil && (!strings.Contains(err.Error(), "timeout") || !strings.Contains(err.Error(), "refused") || strings.Contains(err.Error(), "private")) {
				t.Fatal(err)
			}
		})
	}
}

const challengeName = "_acme-challenge.node.example.org."

func answer(m *dns.Msg, records ...string) *dns.Msg {
	r := new(dns.Msg).SetReply(m)
	r.Authoritative = !m.RecursionDesired
	for _, s := range records {
		rr, err := dns.NewRR(s)
		if err != nil {
			panic(err)
		}
		r.Answer = append(r.Answer, rr)
	}
	return r
}

func recursiveReply(m *dns.Msg) *dns.Msg {
	q := m.Question[0]
	switch q.Qtype {
	case dns.TypeSOA:
		if q.Name == "example.org." {
			return answer(m, "example.org. IN SOA a.example.org. admin.example.org. 1 2 3 4 5")
		}
	case dns.TypeNS:
		return answer(m, "example.org. IN NS a.example.org.", "example.org. IN NS b.example.org.")
	case dns.TypeA:
		if q.Name == "a.example.org." {
			return answer(m, "a.example.org. IN A 192.0.2.1")
		}
		return answer(m, "b.example.org. IN A 192.0.2.2")
	}
	return answer(m)
}

// Only the authoritative UDP packets are dropped. Both transports use the
// real DNS codec and sockets on a random loopback port.
func droppingDNS(t *testing.T, txt func() string) (*dnsResolver, *atomic.Int32, *atomic.Int32) {
	var udp, tcp atomic.Int32
	addr := serveDNS(t, "127.0.0.1:0", func(w dns.ResponseWriter, m *dns.Msg) {
		if m.RecursionDesired {
			if w.RemoteAddr().Network() != "udp" {
				t.Error("recursive TCP")
			}
			w.WriteMsg(recursiveReply(m))
			return
		}
		if m.Question[0].Name != challengeName || m.Question[0].Qtype != dns.TypeTXT {
			t.Error("wrong authoritative query")
		}
		if w.RemoteAddr().Network() == "udp" {
			udp.Add(1)
			return
		}
		tcp.Add(1)
		w.WriteMsg(answer(m, challengeName+` IN TXT "`+txt()+`"`))
	})
	d := newDNSResolver()
	d.servers = []string{addr}
	d.timeout = 100 * time.Millisecond
	exchange := d.exchange
	d.exchange = func(ctx context.Context, network, server string, m *dns.Msg) (*dns.Msg, error) {
		return exchange(ctx, network, addr, m)
	}
	return d, &udp, &tcp
}

func TestDNSAuthoritativeDrop(t *testing.T) {
	t.Setenv("LEGO_EXPERIMENTAL_DNS_TCP_ONLY", "false")
	d, udp, tcp := droppingDNS(t, func() string { return "expected" })
	if !d.propagated(t.Context(), challengeName, "example.org.", "expected") || udp.Load() != 2 || tcp.Load() != 2 {
		t.Fatalf("authoritative udp=%d tcp=%d", udp.Load(), tcp.Load())
	}
}

func TestDNSDelegationAndAllAuthorities(t *testing.T) {
	t.Setenv("LEGO_DISABLE_CNAME_SUPPORT", "false")
	t.Setenv("LEGO_EXPERIMENTAL_DNS_TCP_ONLY", "false")
	d := newDNSResolver()
	d.servers = []string{"127.0.0.1:53"}
	var checked []string
	var second string
	d.exchange = func(ctx context.Context, network, addr string, m *dns.Msg) (*dns.Msg, error) {
		if network != "udp" {
			t.Fatal("unnecessary fallback")
		}
		if m.RecursionDesired {
			if m.Question[0].Name == "_acme-challenge.alias.test." {
				return answer(m, "_acme-challenge.alias.test. IN CNAME "+challengeName), nil
			}
			return recursiveReply(m), nil
		}
		checked = append(checked, addr)
		if addr == "192.0.2.2:53" {
			if second == "" {
				return answer(m), nil
			}
			return answer(m, second), nil
		}
		return answer(m, challengeName+` IN TXT "exp" "ected"`), nil
	}
	name, zone, err := d.target(t.Context(), "alias.test")
	if err != nil || zone != "example.org." || name != challengeName {
		t.Fatal(name, zone, err)
	}
	for _, rr := range []string{"", challengeName + " IN TXT wrong", "other.example.org. IN TXT expected", challengeName + " IN TXT expected"} {
		second = rr
		checked = nil
		if d.propagated(t.Context(), name, zone, "expected") != (rr == challengeName+" IN TXT expected") || !slices.Equal(checked, []string{"192.0.2.1:53", "192.0.2.2:53"}) {
			t.Fatal(rr, checked)
		}
	}
}

func TestDNSCancelStopsFallback(t *testing.T) {
	t.Setenv("LEGO_EXPERIMENTAL_DNS_TCP_ONLY", "false")
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	d := newDNSResolver()
	count := 0
	d.exchange = func(context.Context, string, string, *dns.Msg) (*dns.Msg, error) {
		count++
		cancel()
		return nil, syscall.ETIMEDOUT
	}
	_, err := d.query(ctx, "example.org.", dns.TypeNS, []string{"127.0.0.1:53", "127.0.0.2:53"}, true)
	if count != 1 || !errors.Is(err, context.Canceled) {
		t.Fatal(count, err)
	}
}

func TestDNSParallelIsolation(t *testing.T) {
	for _, force := range []bool{true, false} {
		t.Run(fmt.Sprint(force), func(t *testing.T) {
			t.Parallel()
			d := newDNSResolver()
			d.tcpOnly = force
			var calls []string
			d.exchange = func(ctx context.Context, network, addr string, m *dns.Msg) (*dns.Msg, error) {
				calls = append(calls, network+" "+addr)
				if addr == "192.0.2.1:53" {
					return nil, syscall.ECONNREFUSED
				}
				return recursiveReply(m), nil
			}
			r, err := d.query(t.Context(), "example.org.", dns.TypeNS, []string{"192.0.2.1:53", "192.0.2.2:53"}, true)
			want := []string{"udp 192.0.2.1:53", "tcp 192.0.2.1:53", "udp 192.0.2.2:53"}
			if force {
				want = []string{"tcp 192.0.2.1:53", "tcp 192.0.2.2:53"}
			}
			if err != nil || len(r.Answer) != 2 || !slices.Equal(calls, want) {
				t.Fatal(calls, err)
			}
		})
	}
}

func TestDNSRetryBeforeNextAddress(t *testing.T) {
	t.Setenv("LEGO_EXPERIMENTAL_DNS_TCP_ONLY", "false")
	d := newDNSResolver()
	var calls []string
	d.exchange = func(ctx context.Context, network, addr string, m *dns.Msg) (*dns.Msg, error) {
		if m.RecursionDesired {
			return answer(m, "a.example.org. IN A 192.0.2.1", "a.example.org. IN A 192.0.2.2"), nil
		}
		calls = append(calls, network+" "+addr)
		if addr == "192.0.2.1:53" {
			return nil, syscall.ETIMEDOUT
		}
		return answer(m, challengeName+" IN TXT expected"), nil
	}
	want := []string{"udp 192.0.2.1:53", "tcp 192.0.2.1:53", "udp 192.0.2.2:53"}
	if !d.matches(t.Context(), "a.example.org.", challengeName, "expected") || !slices.Equal(calls, want) {
		t.Fatal(calls)
	}
}
