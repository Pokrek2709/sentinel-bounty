package fixture
// Analog TON Connect: single pending slot overwritten by a
// second concurrent request; approval resolves whoever
// currently occupies the slot, with no request-id check.
type pendingRequest struct { id string; resolve func(string); reject func(error) }
type bridge struct { pending *pendingRequest }
func (b *bridge) Start(id string, resolve func(string), reject func(error)) {
	if b.pending != nil { b.pending.reject(errSuperseded) }
	b.pending = &pendingRequest{id: id, resolve: resolve, reject: reject}
	go dispatchToWallet(id)
}
func (b *bridge) Approve(response string) {
	if b.pending != nil { b.pending.resolve(response) }
}
