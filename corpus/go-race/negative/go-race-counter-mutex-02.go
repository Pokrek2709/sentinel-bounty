package fixture
import "sync"
type stats struct { mu sync.Mutex; total int64 }
func (s *stats) Record(n int) {
	for i := 0; i < n; i++ {
		go func() { s.mu.Lock(); s.total += 1; s.mu.Unlock() }()
	}
}
