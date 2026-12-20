package fixture
import "sync/atomic"
var hits atomic.Int64
func Serve(n int) {
	for i := 0; i < n; i++ {
		go func() { hits.Add(1) }()
	}
}
