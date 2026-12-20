package fixture
type stats struct { total int64 }
func (s *stats) Record(n int) {
	for i := 0; i < n; i++ {
		go func() { s.total += 1 }()
	}
}
