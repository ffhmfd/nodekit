package cert

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-acme/lego/v4/lego"
	legocf "github.com/go-acme/lego/v4/providers/dns/cloudflare"
	"github.com/miekg/dns"
	"nodekit/internal/cloudflare"
)

type testTransport func(*http.Request) (*http.Response, error)

func (f testTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// Sign the CSR that lego actually submitted so the normal hostname and key
// checks must succeed before a bundle can be returned.
func issueTestCert(r *http.Request) ([]byte, error) {
	var jws struct{ Payload string }
	if err := json.NewDecoder(r.Body).Decode(&jws); err != nil {
		return nil, err
	}
	payload, err := base64.RawURLEncoding.DecodeString(jws.Payload)
	if err != nil {
		return nil, err
	}
	var req struct{ CSR string }
	if err = json.Unmarshal(payload, &req); err != nil {
		return nil, err
	}
	raw, err := base64.RawURLEncoding.DecodeString(req.CSR)
	if err != nil {
		return nil, err
	}
	csr, err := x509.ParseCertificateRequest(raw)
	if err != nil {
		return nil, err
	}
	if err = csr.CheckSignature(); err != nil {
		return nil, err
	}
	ca, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: csr.DNSNames, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, leaf, leaf, csr.PublicKey, ca)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), nil
}

func TestDNSOrder(t *testing.T) {
	t.Setenv("LEGO_EXPERIMENTAL_DNS_TCP_ONLY", "false")
	t.Setenv("LEGO_DISABLE_CNAME_SUPPORT", "false")
	for _, tc := range []struct {
		name, wantError             string
		creates, deletes, validates int
	}{
		{"drop", "", 1, 1, 1},
		{"reused", "", 0, 0, 0},
		{"wrong TXT", "propagation", 1, 1, 0},
		{"both failed", "propagation", 1, 1, 0},
		{"permission", "403", 0, 0, 0},
		{"rate limit", "ACME CA rate limit reached", 0, 0, 0},
		{"directory rate limit", "ACME CA rate limit reached", 0, 0, 0},
		{"registration rate limit", "ACME CA rate limit reached", 0, 0, 0},
		{"directory cancellation", "canceled", 0, 0, 0},
		{"registration cancellation", "canceled", 0, 0, 0},
		{"invalid authorization", "authorization", 0, 0, 0},
		{"cancel", "canceled", 1, 0, 0},
		{"recursive timeout", "", 1, 1, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var logs bytes.Buffer
			old := log.Writer()
			log.SetOutput(&logs)
			defer log.SetOutput(old)
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			var orders, creates, deletes, validates, queries, polls atomic.Int32
			var txt, certificate atomic.Value
			txt.Store("")
			resolver, udp, tcp := droppingDNS(t, func() string { return txt.Load().(string) })
			if tc.name != "drop" {
				resolver.exchange = func(ctx context.Context, network, addr string, m *dns.Msg) (*dns.Msg, error) {
					queries.Add(1)
					if ctx.Err() != nil {
						t.Error("DNS after cancellation")
					}
					if m.RecursionDesired {
						if tc.name == "recursive timeout" && network == "udp" {
							return nil, os.ErrDeadlineExceeded
						}
						return recursiveReply(m), nil
					}
					polls.Add(1)
					if tc.name == "cancel" {
						cancel()
						return nil, os.ErrDeadlineExceeded
					}
					if tc.name == "both failed" {
						return nil, os.ErrDeadlineExceeded
					}
					if network != "udp" {
						t.Error("unexpected TCP")
					}
					if tc.name == "wrong TXT" {
						return answer(m, challengeName+" IN TXT sensitive-other"), nil
					}
					return answer(m, challengeName+" IN TXT "+txt.Load().(string)), nil
				}
			}
			const ca = "https://acme-staging-v02.api.letsencrypt.org"
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Replay-Nonce", "bm9uY2U")
				w.Header().Set("Content-Type", "application/json")
				if tc.name == "directory rate limit" && r.URL.Path == "/directory" || tc.name == "registration rate limit" && r.URL.Path == "/account" {
					w.WriteHeader(429)
					fmt.Fprint(w, `{"type":"urn:ietf:params:acme:error:rateLimited","detail":"sensitive-ca"}`)
					return
				}
				switch r.URL.Path {
				case "/directory":
					fmt.Fprintf(w, `{"newAccount":"%s/account","newOrder":"%s/order","newNonce":"%s/nonce"}`, ca, ca, ca)
				case "/nonce":
					w.WriteHeader(204)
				case "/account":
					w.Header().Set("Location", ca+"/acct/1")
					fmt.Fprint(w, `{"status":"valid"}`)
				case "/order":
					orders.Add(1)
					if tc.name == "rate limit" {
						w.WriteHeader(429)
						fmt.Fprint(w, `{"type":"urn:ietf:params:acme:error:rateLimited","detail":"sensitive-ca"}`)
						return
					}
					w.Header().Set("Location", ca+"/order/1")
					fmt.Fprintf(w, `{"status":"pending","identifiers":[{"type":"dns","value":"node.example.org"}],"authorizations":["%s/auth"],"finalize":"%s/final"}`, ca, ca)
				case "/auth":
					status := "pending"
					if tc.name == "reused" || validates.Load() > 0 {
						status = "valid"
					}
					if tc.name == "invalid authorization" {
						status = "invalid"
					}
					fmt.Fprintf(w, `{"status":%q,"identifier":{"type":"dns","value":"node.example.org"},"challenges":[{"type":"dns-01","url":"%s/check","token":"sensitive-token"}]}`, status, ca)
				case "/client/v4/zones":
					if r.URL.Query().Get("name") != "example.org" || r.Header.Get("Authorization") != "Bearer sensitive-secret" {
						t.Error("incorrect zone or credentials")
					}
					if tc.name == "permission" {
						w.WriteHeader(403)
						fmt.Fprint(w, `{"errors":[{"message":"sensitive-api"}]}`)
						return
					}
					fmt.Fprint(w, `{"success":true,"result":[{"id":"z","name":"example.org"}]}`)
				case "/client/v4/zones/z/dns_records":
					creates.Add(1)
					var rec cloudflare.Record
					if json.NewDecoder(r.Body).Decode(&rec) != nil || r.Method != "POST" || rec.Name != "_acme-challenge.node.example.org" || rec.Type != "TXT" || len(rec.Content) != 45 || rec.TTL != 120 {
						t.Error("incorrect TXT creation")
					}
					txt.Store(strings.Trim(rec.Content, `"`))
					fmt.Fprint(w, `{"success":true,"result":{"id":"r"}}`)
				case "/client/v4/zones/z/dns_records/r":
					if r.Method != "DELETE" {
						t.Error("expected cleanup")
					}
					deletes.Add(1)
					fmt.Fprint(w, `{"success":true}`)
				case "/check":
					validates.Add(1)
					if tc.name == "drop" && tcp.Load() != 2 {
						t.Error("premature validation")
					}
					w.Header().Set("Link", "<"+ca+"/auth>; rel=\"up\"")
					fmt.Fprint(w, `{"status":"pending"}`)
				case "/final":
					cert, err := issueTestCert(r)
					if err != nil {
						t.Error(err)
						w.WriteHeader(400)
						return
					}
					certificate.Store(cert)
					fmt.Fprintf(w, `{"status":"valid","certificate":"%s/cert"}`, ca)
				case "/cert":
					w.Write(certificate.Load().([]byte))
				default:
					t.Error("unexpected path", r.URL.Path)
					w.WriteHeader(404)
				}
			}))
			defer server.Close()
			transport := testTransport(func(r *http.Request) (*http.Response, error) {
				if tc.name == "directory cancellation" && r.URL.Path == "/directory" || tc.name == "registration cancellation" && r.URL.Path == "/account" {
					cancel()
					return nil, ctx.Err()
				}
				clone := r.Clone(r.Context())
				clone.URL.Host = server.Listener.Addr().String()
				return server.Client().Transport.RoundTrip(clone)
			})
			dir := t.TempDir()
			path := filepath.Join(dir, "token")
			if err := os.WriteFile(path, []byte("sensitive-secret"), 0600); err != nil {
				t.Fatal(err)
			}
			o := Options{Domain: "node.example.org", Email: "test@example.org", TokenFile: path, StateDir: dir, DirectoryURL: lego.LEDirectoryStaging}
			cfg := legocf.NewDefaultConfig()
			cfg.TTL = 120
			cfg.PollingInterval = 10 * time.Millisecond
			cfg.PropagationTimeout = time.Second
			if tc.name != "drop" {
				cfg.PropagationTimeout = 100 * time.Millisecond
			}
			bundle, err := obtain(ctx, o, resolver, cfg, transport)
			if tc.wantError == "" {
				if err != nil || bundle.NotAfter.IsZero() {
					t.Fatal(err)
				}
			} else if err == nil || !strings.Contains(err.Error(), tc.wantError) {
				t.Fatalf("expected %s, got %v", tc.wantError, err)
			}
			if strings.HasSuffix(tc.name, "rate limit") && err.Error() != tc.wantError {
				t.Fatal("incorrect rate limit classification", err)
			}
			if tc.wantError == "canceled" && !errors.Is(err, context.Canceled) {
				t.Fatal("lost cancellation", err)
			}
			wantOrders := int32(1)
			if strings.HasPrefix(tc.name, "directory ") || strings.HasPrefix(tc.name, "registration ") {
				wantOrders = 0
			}
			if orders.Load() != wantOrders || int(creates.Load()) != tc.creates || int(deletes.Load()) != tc.deletes || int(validates.Load()) != tc.validates {
				t.Fatalf("orders=%d creates=%d deletes=%d validations=%d", orders.Load(), creates.Load(), deletes.Load(), validates.Load())
			}
			if tc.name == "drop" && (udp.Load() != 2 || tcp.Load() != 2) {
				t.Fatal("missing transport retry")
			}
			if tc.name == "wrong TXT" && polls.Load() < 2 {
				t.Fatal("stopped before propagation timeout")
			}
			if (wantOrders == 0 || tc.name == "rate limit" || tc.name == "reused") && queries.Load() != 0 {
				t.Error("unexpected DNS")
			}
			output := logs.String() + fmt.Sprint(err)
			if strings.Contains(output, "sensitive-") || txt.Load() != "" && strings.Contains(output, txt.Load().(string)) {
				t.Fatal("secret leaked")
			}
		})
	}
}
