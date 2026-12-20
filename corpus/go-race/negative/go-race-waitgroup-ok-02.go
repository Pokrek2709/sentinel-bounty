package fixture
import "sync"
func Run(items []string) {
	var wg sync.WaitGroup
	wg.Add(len(items))
	for _, it := range items {
		go func(it string) { defer wg.Done(); process(it) }(it)
	}
	wg.Wait()
}
