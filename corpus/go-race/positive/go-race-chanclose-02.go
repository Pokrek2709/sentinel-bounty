package fixture
func Run(ch chan int) {
	defer close(ch)
	for v := range input { ch <- v }
	close(ch)
}
