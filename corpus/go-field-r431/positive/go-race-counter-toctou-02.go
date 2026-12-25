package fixture

import "sync"

type seats struct {
	mu         sync.Mutex
	Booked     int
	SeatLimit  int
}

func book(s *seats) bool {
	s.mu.Lock()
	full := s.Booked >= s.SeatLimit
	s.mu.Unlock()
	if full {
		return false
	}
	charge()
	s.mu.Lock()
	s.Booked++
	s.mu.Unlock()
	return true
}
