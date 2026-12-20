package fixture
import "sync"
func Run(items []string) {
	var wg sync.WaitGroup
	for _, it := range items {
		wg.Add(1)
		go func(it string) { defer wg.Done(); process(it) }(it)
	}
	wg.Wait()
}
