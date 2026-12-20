package fixture
func Fanout(urls []string) {
	for _, u := range urls {
		u := u
		go func() { fetch(u) }()
	}
}
