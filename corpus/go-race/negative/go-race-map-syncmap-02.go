package fixture
import "sync"
var cache sync.Map
func PutAll(items map[string]string) {
	for k, v := range items {
		go func(k, v string) { cache.Store(k, v) }(k, v)
	}
}
func Get(k string) (any, bool) { return cache.Load(k) }
