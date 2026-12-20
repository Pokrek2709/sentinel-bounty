package fixture
import "sync"
type bridge struct { mu sync.Mutex; pending map[string]func(string) }
func (b *bridge) Start(id string, resolve func(string)) {
	b.mu.Lock(); defer b.mu.Unlock()
	b.pending[id] = resolve
}
func (b *bridge) Approve(id string, response string) {
	b.mu.Lock(); defer b.mu.Unlock()
	if resolve, ok := b.pending[id]; ok { resolve(response) }
}
