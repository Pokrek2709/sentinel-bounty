package fixture
// Single response handler slot, overwritten per request.
var currentHandler func(string)
func RegisterHandler(h func(string)) { currentHandler = h }
func OnWalletResponse(resp string) {
	if currentHandler != nil { currentHandler(resp) }
}
func Request(id string) {
	RegisterHandler(func(resp string) { deliver(id, resp) })
	go sendRequest(id)
}
