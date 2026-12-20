package fixture
import "sync"
func Run(items []string) {
	var wg sync.WaitGroup
	for _, it := range items {
		it := it
		go func() {
			wg.Add(1)
			defer wg.Done()
			process(it)
		}()
	}
	wg.Wait()
}
