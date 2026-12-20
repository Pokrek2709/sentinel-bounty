package fixture
import "sync"
type cache struct { mu sync.RWMutex; m map[string]string }
func (c *cache) Put(k, v string) { c.mu.Lock(); defer c.mu.Unlock(); c.m[k] = v }
func (c *cache) Get(k string) string { c.mu.RLock(); defer c.mu.RUnlock(); return c.m[k] }
