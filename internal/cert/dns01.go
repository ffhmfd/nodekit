package cert

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/cenkalti/backoff/v4"
	"github.com/go-acme/lego/v4/acme"
	"github.com/go-acme/lego/v4/acme/api"
	"github.com/go-acme/lego/v4/challenge"
	"github.com/go-acme/lego/v4/challenge/dns01"
	legocf "github.com/go-acme/lego/v4/providers/dns/cloudflare"

	"nodekit/internal/cloudflare"
)

type dnsSolver struct {
	ctx      context.Context
	core     *api.Core
	client   *cloudflare.Client
	resolver *dnsResolver
	config   *legocf.Config
	domain   string
}

var (
	errAuthorization = errors.New("ACME authorization failed")
	errPropagation   = errors.New("DNS-01 propagation timed out; check DNS reachability and authoritative TXT records")
	errDiscovery     = errors.New("DNS-01 zone discovery failed; check CNAME and SOA resolution")
)

// ACME errors can contain the challenge token, TXT content or response body.
func issuanceError(ctx context.Context, err error, fallback string) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	var cf *cloudflare.APIError
	var problem *acme.ProblemDetails
	switch {
	case errors.As(err, &cf):
		return cf
	case errors.As(err, &problem) && (problem.HTTPStatus == http.StatusTooManyRequests || problem.Type == "urn:ietf:params:acme:error:rateLimited"):
		return errors.New("ACME CA rate limit reached")
	case errors.Is(err, errPropagation):
		return errPropagation
	case errors.Is(err, errDiscovery):
		return errDiscovery
	case errors.Is(err, errAuthorization):
		return errAuthorization
	default:
		return errors.New(fallback)
	}
}

// NodeKit requests exactly one domain per order. Only solve its matching
// pending authorization; the CA can also reuse an already valid one.
func (s *dnsSolver) Solve(auths []acme.Authorization) error {
	if len(auths) != 1 || auths[0].Identifier.Type != "dns" || !strings.EqualFold(auths[0].Identifier.Value, s.domain) {
		return errAuthorization
	}
	auth := auths[0]
	if auth.Status == acme.StatusValid {
		return nil
	}
	ch, err := challenge.FindChallenge(challenge.DNS01, auth)
	if auth.Status != acme.StatusPending || err != nil || ch.Token == "" || ch.URL == "" {
		return errAuthorization
	}
	keyAuth, err := s.core.GetKeyAuthorization(ch.Token)
	if err != nil {
		return errAuthorization
	}
	digest := sha256.Sum256([]byte(keyAuth))
	value := base64.RawURLEncoding.EncodeToString(digest[:])
	name, zone, err := s.resolver.target(s.ctx, s.domain)
	if err != nil {
		return errDiscovery
	}
	zoneID, err := s.client.ZoneID(s.ctx, dns01.UnFqdn(zone))
	if err != nil {
		return err
	}
	record, err := s.client.Create(s.ctx, zoneID, cloudflare.Record{
		Type: "TXT", Name: dns01.UnFqdn(name), Content: strconv.Quote(value), TTL: s.config.TTL,
	})
	if err != nil {
		return err
	}
	if record.ID == "" {
		return errors.New("missing Cloudflare record ID")
	}
	defer func() {
		if s.client.Delete(s.ctx, zoneID, record.ID) != nil {
			log.Print("DNS-01: temporary TXT cleanup failed; check Cloudflare records")
		}
	}()
	if err = s.waitForTXT(name, zone, value); err != nil {
		return err
	}
	return s.validate(ch.URL)
}

func (s *dnsSolver) waitForTXT(name, zone, value string) error {
	ctx, cancel := context.WithTimeout(s.ctx, s.config.PropagationTimeout)
	defer cancel()
	for {
		select {
		case <-ctx.Done():
			return errPropagation
		case <-time.After(s.config.PollingInterval):
		}
		if s.resolver.propagated(ctx, name, zone, value) && ctx.Err() == nil {
			return nil
		}
	}
}

func (s *dnsSolver) validate(url string) error {
	if err := s.ctx.Err(); err != nil {
		return err
	}
	result, err := s.core.Challenges.New(url)
	if err != nil {
		return err
	}
	switch result.Status {
	case acme.StatusValid:
		return nil
	case acme.StatusPending, acme.StatusProcessing:
	default:
		return errAuthorization
	}
	// Match lego's authorization polling policy and make sleeps cancellable.
	seconds, err := strconv.Atoi(result.RetryAfter)
	if err != nil || seconds <= 0 || seconds > 3600 {
		seconds = 5
	}
	bo := backoff.NewExponentialBackOff()
	bo.InitialInterval = time.Duration(seconds) * time.Second
	bo.MaxInterval = 10 * bo.InitialInterval
	bo.MaxElapsedTime = 100 * bo.InitialInterval
	return backoff.Retry(func() error {
		auth, err := s.core.Authorizations.Get(result.AuthorizationURL)
		if err != nil {
			return backoff.Permanent(err)
		}
		switch auth.Status {
		case acme.StatusValid:
			return nil
		case acme.StatusPending, acme.StatusProcessing:
			return errAuthorization
		default:
			return backoff.Permanent(errAuthorization)
		}
	}, backoff.WithContext(bo, s.ctx))
}
