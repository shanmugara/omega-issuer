package signer

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	omegaissuerapi "github.com/cert-manager/sample-external-issuer/api/v1alpha1"
)

func testSigner(url string, newClient func(context.Context) (*http.Client, error)) *omegaSigner {
	return &omegaSigner{
		spec: &omegaissuerapi.IssuerSpec{URL: url},
		clients: &clientProvider{
			newClient:      newClient,
			spireTimeout:   200 * time.Millisecond,
			requestTimeout: 200 * time.Millisecond,
		},
	}
}

func plainClient(context.Context) (*http.Client, error) { return &http.Client{}, nil }

func signingServer(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]string
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if body["csrb64"] != base64.StdEncoding.EncodeToString([]byte("csr")) {
			http.Error(w, "unexpected CSR", http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"certificate": "PEM"})
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestSignSharesOneClient(t *testing.T) {
	srv := signingServer(t)
	var created atomic.Int32
	s := testSigner(srv.URL, func(ctx context.Context) (*http.Client, error) {
		created.Add(1)
		return plainClient(ctx)
	})

	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			cert, err := s.Sign(context.Background(), []byte("csr"))
			if err != nil || string(cert) != "PEM" {
				t.Errorf("Sign() = %q, %v", cert, err)
			}
		}()
	}
	wg.Wait()

	if n := created.Load(); n != 1 {
		t.Errorf("created %d SPIRE clients, want 1", n)
	}
}

// The client must keep working after the context that first created it is cancelled.
func TestSignAfterFirstContextCancelled(t *testing.T) {
	s := testSigner(signingServer(t).URL, plainClient)
	ctx, cancel := context.WithCancel(context.Background())
	if _, err := s.Sign(ctx, []byte("csr")); err != nil {
		t.Fatal(err)
	}
	cancel()
	if _, err := s.Sign(context.Background(), []byte("csr")); err != nil {
		t.Fatal(err)
	}
}

func TestSignTimesOutWhenServerHangs(t *testing.T) {
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-release }))
	defer srv.Close()
	defer close(release)

	assertDeadline(t, testSigner(srv.URL, plainClient))
}

func TestSignTimesOutWhenResponseBodyHangs(t *testing.T) {
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		<-release
	}))
	defer srv.Close()
	defer close(release)

	assertDeadline(t, testSigner(srv.URL, plainClient))
}

func TestSignRecoversAfterSpireFailure(t *testing.T) {
	down := true
	s := testSigner(signingServer(t).URL, func(ctx context.Context) (*http.Client, error) {
		if down {
			<-ctx.Done()
			return nil, ctx.Err()
		}
		return plainClient(ctx)
	})

	assertDeadline(t, s)
	down = false
	if _, err := s.Sign(context.Background(), []byte("csr")); err != nil {
		t.Fatalf("Sign() after SPIRE recovered: %v", err)
	}
}

// Uses the real SPIRE library against a socket that does not exist.
func TestSignFailsWithoutSpireAgent(t *testing.T) {
	t.Setenv("SPIFFE_ENDPOINT_SOCKET", "unix://"+filepath.Join(t.TempDir(), "missing.sock"))
	s := testSigner("https://127.0.0.1:1", newSpireClient)

	start := time.Now()
	if _, err := s.Sign(context.Background(), []byte("csr")); err == nil {
		t.Fatal("Sign() succeeded without a SPIRE agent")
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("Sign() took %s", d)
	}
}

func assertDeadline(t *testing.T, s *omegaSigner) {
	t.Helper()
	start := time.Now()
	_, err := s.Sign(context.Background(), []byte("csr"))
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("Sign() error = %v, want deadline exceeded", err)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("Sign() took %s", d)
	}
}
