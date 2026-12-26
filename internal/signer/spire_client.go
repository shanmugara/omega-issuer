package signer

import (
	"context"
	"fmt"
	"net/http"
	"sync"
	"time"

	"github.com/shanmugara/spireauthlib"
	"github.com/sirupsen/logrus"
)

const (
	// spireTimeout limits how long to wait for the SPIRE agent to provide an SVID.
	spireTimeout = 10 * time.Second
	// requestTimeout limits the whole signing API call, including reading the response.
	requestTimeout = 30 * time.Second
)

// clientProvider creates the SPIRE-authenticated HTTP client once and shares it.
//
// Each client holds an open SPIRE Workload API stream that cannot be closed from
// here, so creating one per request leaks. The stream reconnects and picks up
// rotated SVIDs by itself, so a single client stays valid.
type clientProvider struct {
	newClient      func(context.Context) (*http.Client, error)
	spireTimeout   time.Duration
	requestTimeout time.Duration

	mu     sync.Mutex
	client *http.Client
}

// spireClients is shared by all issuers, because they all use the pod's own SVID.
var spireClients = &clientProvider{
	newClient:      newSpireClient,
	spireTimeout:   spireTimeout,
	requestTimeout: requestTimeout,
}

func newSpireClient(ctx context.Context) (*http.Client, error) {
	auth := spireauthlib.ClientAuth{Logger: logrus.New()}
	client, err := auth.GetTlsClient(ctx)
	if err != nil {
		return nil, err
	}
	// Signing is infrequent. A new connection each time always presents the
	// current SVID and never reuses a connection that has gone stale.
	if t, ok := client.Transport.(*http.Transport); ok {
		t.DisableKeepAlives = true
	}
	return client, nil
}

// get returns the shared client. A failure is not cached, so the next call tries again.
func (p *clientProvider) get(ctx context.Context) (*http.Client, error) {
	p.mu.Lock()
	defer p.mu.Unlock()

	if p.client != nil {
		return p.client, nil
	}

	ctx, cancel := context.WithTimeout(ctx, p.spireTimeout)
	defer cancel()

	client, err := p.newClient(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to get SPIRE identity: %w", err)
	}
	p.client = client
	return client, nil
}
