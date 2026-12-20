package fixture
var hits int
func Serve(n int) {
	for i := 0; i < n; i++ {
		go func() { hits++ }()
	}
}
