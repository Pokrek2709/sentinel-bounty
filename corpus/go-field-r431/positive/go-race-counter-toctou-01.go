package fixture

import "sync"

type quota struct {
	mu        sync.RWMutex
	Used      int
	QuotaMax  int
}

func download(q *quota) bool {
	q.mu.RLock()
	allowed := q.Used < q.QuotaMax
	q.mu.RUnlock()
	if !allowed {
		return false
	}
	serve()
	q.mu.Lock()
	q.Used++
	q.mu.Unlock()
	return true
}
