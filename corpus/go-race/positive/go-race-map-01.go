package fixture
var cache = map[string]string{}
func PutAll(items map[string]string) {
	for k, v := range items {
		go func(k, v string) { cache[k] = v }(k, v)
	}
}
func Get(k string) string { return cache[k] }
