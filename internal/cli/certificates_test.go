package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"nodekit/internal/cert"
	"nodekit/internal/cloudflare"
	"nodekit/internal/model"
	"nodekit/internal/platform"
	"nodekit/internal/store"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestManualRenewDelegatesToServiceIdentity(t *testing.T) {
	root, e := os.MkdirTemp("", "nk-cert-")
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { os.RemoveAll(root) })
	p := makePaths(root, "")
	os.MkdirAll(p.Run, 0700)
	ln, e := net.Listen("unix", filepath.Join(p.Run, "admin.sock"))
	if e != nil {
		t.Fatal(e)
	}
	called := false
	config, _ := model.New()
	s := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/config" {
			json.NewEncoder(w).Encode(config)
			return
		}
		if r.Method == "POST" && r.URL.Path == "/cert/renew" {
			called = true
			w.WriteHeader(204)
			return
		}
		http.NotFound(w, r)
	})}
	go s.Serve(ln)
	defer s.Close()
	var stderr bytes.Buffer
	if code := Run(context.Background(), []string{"--root", p.Root, "cert", "renew"}, bytes.NewReader(nil), io.Discard, &stderr); code != 0 || !called {
		t.Fatal("renewal not delegated", code, stderr.String())
	}
}

type failingIssuer struct{}

func (failingIssuer) Obtain(context.Context, cert.Options) (cert.Bundle, error) {
	return cert.Bundle{}, errors.New("provider failure")
}

type certBackend struct{ db *store.Store }

func (b certBackend) View(context.Context) (store.Record, error) { return b.db.Load() }
func (b certBackend) Change(_ context.Context, c model.Config) error {
	return b.db.Update(func(r *store.Record) error { r.Config = c; return nil })
}
func TestRenewalFailureIsPersistedWithoutChangingCertificate(t *testing.T) {
	p := makePaths(t.TempDir(), "")
	db, e := p.db()
	if e != nil {
		t.Fatal(e)
	}
	defer db.Close()
	config, _ := model.New()
	config.CertID = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	db.Update(func(r *store.Record) error { r.Config = config; return nil })
	ctl := certificateController{db: db, backend: certBackend{db}, paths: p, runtime: runtimeConfig{TokenFile: "configured"}, issuer: failingIssuer{}}
	if e = ctl.Renew(context.Background(), ""); e == nil {
		t.Fatal("renewal unexpectedly succeeded")
	}
	r, e := db.Load()
	if e != nil || r.Config.CertID != config.CertID || r.Certificate.Error == "" || !r.Certificate.NextAttempt.After(time.Now()) {
		t.Fatal("renewal failure disappeared", r.Certificate, e)
	}
}

func TestAutomaticRenewalRetainsCertificateAndBacksOff(t *testing.T) {
	p := makePaths(t.TempDir(), "")
	db, err := p.db()
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	c, err := model.New()
	if err != nil {
		t.Fatal(err)
	}
	c.Domain = "node.example.org"
	old := issuanceBundle(t, c.Domain)
	root := filepath.Join(p.Data, "certs")
	c.CertID, err = cert.Store(root, old, c.Domain, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err = db.Update(func(r *store.Record) error { r.Config = c; return nil }); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	ctl := certificateController{db: db, backend: certBackend{db}, paths: p, runtime: runtimeConfig{TokenFile: "configured"}, issuer: issuerFunc(func(_ context.Context, o cert.Options) (cert.Bundle, error) {
		if o.Domain != c.Domain || o.TokenFile != "configured" {
			t.Fatal("incorrect renewal options")
		}
		cancel()
		return cert.Bundle{}, errors.New("DNS propagation failed")
	})}
	ctl.run(ctx)
	r, err := db.Load()
	if err != nil || r.Config.CertID != c.CertID || r.Certificate.Failures != 1 || r.Certificate.NextAttempt.Before(r.Certificate.LastAttempt.Add(time.Hour)) {
		t.Fatal("missing renewal backoff", err)
	}
	got, err := cert.Load(root, c.CertID)
	if err != nil || !bytes.Equal(got.Certificate, old.Certificate) {
		t.Fatal("old certificate unavailable", err)
	}
}

// Stop at the first CA request. The full order and wire-level DNS paths
// are exercised separately in internal/cert.
type installTransport struct {
	directories int
	record      cloudflare.Record
}

func (tr *installTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Path == "/directory" {
		tr.directories++
		return nil, errors.New("test CA unavailable")
	}
	if r.URL.Host != "api.cloudflare.com" {
		return nil, errors.New("unexpected request")
	}
	var result any
	switch r.Method {
	case "POST":
		if err := json.NewDecoder(r.Body).Decode(&tr.record); err != nil {
			return nil, err
		}
		tr.record.ID = "created"
		result = tr.record
	case "GET":
		if strings.HasSuffix(r.URL.Path, "/created") {
			result = tr.record
		} else if tr.record.ID != "" {
			result = []cloudflare.Record{tr.record}
		} else {
			result = []cloudflare.Record{}
		}
	case "DELETE":
		tr.record = cloudflare.Record{}
	}
	data, err := json.Marshal(map[string]any{"success": true, "result": result})
	if err != nil {
		return nil, err
	}
	return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(data)), Header: make(http.Header)}, nil
}

func TestInstallCertificatePaths(t *testing.T) {
	for _, mode := range []string{"init", "resume", "import"} {
		t.Run(mode, func(t *testing.T) {
			if mode == "resume" && os.Geteuid() != 0 {
				t.Skip("setup requires root")
			}
			tr := &installTransport{}
			orig := http.DefaultTransport
			http.DefaultTransport = tr
			defer func() { http.DefaultTransport = orig }()
			p := makePaths(t.TempDir(), "/missing-test-core")
			token := filepath.Join(p.Root, "token")
			if err := os.WriteFile(token, []byte("fixture-token"), 0600); err != nil {
				t.Fatal(err)
			}
			const domain = "node.example.org"
			args := []string{"--domain", domain, "--address", "8.8.8.8", "--subscription-mode", "cloudflare", "--email", "test@example.org", "--token-file", token}
			var err error
			if mode == "resume" {
				c, e := model.New()
				if e != nil {
					t.Fatal(e)
				}
				c.Domain = domain
				c.Address = "8.8.8.8"
				c.SubscriptionMode = "cloudflare"
				c.SubscriptionPort = 8443
				c.ManagedDNS = true
				for _, dir := range []string{p.Etc, p.Opt} {
					if e := platform.Claim(dir); e != nil {
						t.Fatal(e)
					}
				}
				if e := writeJSON(filepath.Join(p.Etc, "setup.json"), setupInput{Config: c, Firewall: "manual", TokenPath: token, Email: "test@example.org", ZoneID: "z"}); e != nil {
					t.Fatal(e)
				}
				err = setupCommand(t.Context(), p, []string{"--resume"}, strings.NewReader(""), io.Discard)
			} else {
				if mode == "import" {
					b := issuanceBundle(t, domain)
					crt, key := filepath.Join(p.Root, "cert.pem"), filepath.Join(p.Root, "key.pem")
					if e := os.WriteFile(crt, b.Certificate, 0600); e != nil {
						t.Fatal(e)
					}
					if e := os.WriteFile(key, b.PrivateKey, 0600); e != nil {
						t.Fatal(e)
					}
					args = append(args, "--certificate", crt, "--key", key)
				}
				err = initialize(t.Context(), p, args, strings.NewReader(""), io.Discard)
			}
			if mode == "import" {
				if tr.directories != 0 || err == nil || !strings.Contains(err.Error(), "生成与校验内核配置") {
					t.Fatal("import did not bypass issuance", err)
				}
			} else if tr.directories != 1 || err == nil || !strings.Contains(err.Error(), "ACME client initialization failed") {
				t.Fatal("did not reach issuer exactly once", err)
			}
		})
	}
}
