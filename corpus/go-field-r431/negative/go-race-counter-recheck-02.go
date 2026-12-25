package fixture

import "sync"

type quota struct {
	mu       sync.RWMutex
	Used     int
	QuotaMax int
}

func download(q *quota) bool {
	q.mu.RLock()
	allowed := q.Used < q.QuotaMax
	q.mu.RUnlock()
	if !allowed {
		return false
	}
	q.mu.Lock()
	if q.Used >= q.QuotaMax {
		q.mu.Unlock()
		return false
	}
	q.Used++
	q.mu.Unlock()
	serve()
	return true
}
