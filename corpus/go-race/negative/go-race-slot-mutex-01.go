package fixture
import "sync"
type pendingRequest struct { id string; resolve func(string) }
type bridge struct { mu sync.Mutex; pending *pendingRequest }
func (b *bridge) Start(id string, resolve func(string)) {
	b.mu.Lock(); defer b.mu.Unlock()
	if b.pending != nil { return }
	b.pending = &pendingRequest{id: id, resolve: resolve}
}
func (b *bridge) Approve(id string, response string) {
	b.mu.Lock(); defer b.mu.Unlock()
	if b.pending != nil && b.pending.id == id { b.pending.resolve(response) }
}
