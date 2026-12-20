package fixture
import "sync"
type worker struct { done chan struct{}; once sync.Once }
func (w *worker) Stop() { w.once.Do(func() { close(w.done) }) }
func (w *worker) Shutdown() { w.Stop() }
