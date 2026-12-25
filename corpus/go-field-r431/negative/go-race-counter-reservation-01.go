package fixture

import "sync"

type quota struct {
	mu       sync.Mutex
	Used     int
	QuotaMax int
}

func download(q *quota) bool {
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
