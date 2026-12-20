package fixture
// Pre-Go1.22 loop-variable capture (module declares go 1.21).
func Fanout(urls []string) {
	for _, u := range urls {
		go func() { fetch(u) }()
	}
}
