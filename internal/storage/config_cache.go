package storage

import (
	"context"
	"sync"
	"time"
)

type cachedTenantCfg struct {
	cfg       TenantConfig
	expiresAt time.Time
}

// CachedConfigStore wraps ControlPlaneStore with a short TTL in-memory cache so
// hot-reloaded tenant configs take effect without hammering PostgreSQL on every call.
type CachedConfigStore struct {
	inner ControlPlaneStore
	ttl   time.Duration

	mu    sync.RWMutex
	cache map[string]cachedTenantCfg
}

// NewCachedConfigStore creates a CachedConfigStore with the given TTL (default 10s).
func NewCachedConfigStore(inner ControlPlaneStore, ttl time.Duration) *CachedConfigStore {
	if ttl <= 0 {
		ttl = 10 * time.Second
	}
	return &CachedConfigStore{
		inner: inner,
		ttl:   ttl,
		cache: make(map[string]cachedTenantCfg),
	}
}

// Invalidate removes tenantID from the cache so dashboard updates take effect immediately.
func (c *CachedConfigStore) Invalidate(tenantID string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.cache, tenantID)
}

func (c *CachedConfigStore) ListServers(ctx context.Context) ([]MCPServer, error) {
	return c.inner.ListServers(ctx)
}

func (c *CachedConfigStore) GetServer(ctx context.Context, name string) (MCPServer, error) {
	return c.inner.GetServer(ctx, name)
}

func (c *CachedConfigStore) UpsertServer(ctx context.Context, srv MCPServer) error {
	return c.inner.UpsertServer(ctx, srv)
}

func (c *CachedConfigStore) DeleteServer(ctx context.Context, name string) error {
	return c.inner.DeleteServer(ctx, name)
}

func (c *CachedConfigStore) GetTenantConfig(ctx context.Context, tenantID string) (TenantConfig, error) {
	c.mu.RLock()
	if entry, ok := c.cache[tenantID]; ok && time.Now().Before(entry.expiresAt) {
		c.mu.RUnlock()
		return entry.cfg, nil
	}
	c.mu.RUnlock()

	cfg, err := c.inner.GetTenantConfig(ctx, tenantID)
	if err != nil {
		return DefaultTenantConfig(tenantID), err
	}

	c.mu.Lock()
	c.cache[tenantID] = cachedTenantCfg{cfg: cfg, expiresAt: time.Now().Add(c.ttl)}
	c.mu.Unlock()
	return cfg, nil
}

func (c *CachedConfigStore) UpsertTenantConfig(ctx context.Context, cfg TenantConfig) error {
	if err := c.inner.UpsertTenantConfig(ctx, cfg); err != nil {
		return err
	}
	c.Invalidate(cfg.TenantID)
	return nil
}
