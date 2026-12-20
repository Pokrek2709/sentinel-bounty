package fixture
type worker struct { done chan struct{} }
func (w *worker) Stop() { close(w.done) }
func (w *worker) Shutdown() { close(w.done) }
