package fixture

import "net/http"

func healthCheck() (*http.Response, error) {
	return http.Get("https://api.example.com/health")
}
