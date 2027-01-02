package controller

import (
	"context"
	"crypto/sha256"
	"fmt"
	"net/http"
	"sync"
	"time"

	v1alpha1 "github.com/duchaineo1/pihole-operator/api/v1alpha1"
	"github.com/go-logr/logr"
)

type sidKeyState struct {
	mu sync.Mutex

	sid      string
	obtained time.Time
	validFor time.Duration

	failCount   int
	lastFailure time.Time
}

type sidManager struct {
	mu     sync.Mutex
	states map[string]*sidKeyState
}

func newSIDManager() *sidManager {
	return &sidManager{states: make(map[string]*sidKeyState)}
}

var sharedSIDManager = newSIDManager()

func (m *sidManager) stateFor(key string) *sidKeyState {
	m.mu.Lock()
	defer m.mu.Unlock()

	st, ok := m.states[key]
	if !ok {
		st = &sidKeyState{}
		m.states[key] = st
	}
	return st
}

// Invalidate clears the cached SID for the given key, forcing re-authentication on next use.
func (m *sidManager) Invalidate(key string) {
	st := m.stateFor(key)
	st.mu.Lock()
	defer st.mu.Unlock()
	st.sid = ""
	st.obtained = time.Time{}
}

func (m *sidManager) GetOrAuthenticate(ctx context.Context, key string, validFor time.Duration, log logr.Logger, authFn func(context.Context) (string, error)) (string, error) {
	st := m.stateFor(key)
	st.mu.Lock()
	defer st.mu.Unlock()

	now := time.Now()
	if st.sid != "" && now.Sub(st.obtained) < st.validFor {
		return st.sid, nil
	}

	if st.failCount > 0 {
		backoff := authBackoff(st.failCount)
		if now.Sub(st.lastFailure) < backoff {
			return "", fmt.Errorf("auth throttled for %s (retry in %s)", key, backoff-now.Sub(st.lastFailure))
		}
	}

	sid, err := authFn(ctx)
	if err != nil {
		st.failCount++
		st.lastFailure = now
		return "", err
	}

	st.sid = sid
	st.obtained = now
	st.validFor = validFor
	st.failCount = 0
	st.lastFailure = time.Time{}
	log.Info("Authenticated and cached Pi-hole session", "cacheKey", key, "validFor", validFor.String())
	return st.sid, nil
}

func authBackoff(failures int) time.Duration {
	// 1s, 2s, 4s, ... up to 30s
	backoff := time.Second << (failures - 1)
	if backoff > 30*time.Second {
		return 30 * time.Second
	}
	return backoff
}

// httpClientCache caches one HTTP client per Pihole to avoid creating new
// connection pools on every reconcile.
type httpClientCache struct {
	mu      sync.Mutex
	clients map[string]cachedHTTPClient
}

type cachedHTTPClient struct {
	client *http.Client
	// fingerprint identifies the TLS settings the client was built with.
	fingerprint string
}

func newHTTPClientCache() *httpClientCache {
	return &httpClientCache{clients: make(map[string]cachedHTTPClient)}
}

var sharedHTTPClientCache = newHTTPClientCache()

// Get returns the client for a Pihole, rebuilding it when spec.tls or the CA
// certificate has changed since it was cached.
func (c *httpClientCache) Get(pihole *v1alpha1.Pihole, caData []byte) *http.Client {
	key := fmt.Sprintf("%s/%s", pihole.Namespace, pihole.Name)
	verify := pihole.Spec.TLS != nil && pihole.Spec.TLS.Enabled
	fingerprint := fmt.Sprintf("%t/%x", verify, sha256.Sum256(caData))

	c.mu.Lock()
	defer c.mu.Unlock()

	cached, ok := c.clients[key]
	if ok && cached.fingerprint == fingerprint {
		return cached.client
	}
	if ok {
		cached.client.CloseIdleConnections()
	}

	client := buildHTTPClient(buildTLSConfig(pihole.Spec.TLS, caData))
	c.clients[key] = cachedHTTPClient{client: client, fingerprint: fingerprint}
	return client
}
