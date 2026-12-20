package fixture

import (
	"fmt"
	"net/http"
)

func fetchInternal(r *http.Request) (*http.Response, error) {
	host := r.Header.Get("X-Target-Host")
	target := fmt.Sprintf("https://%s/internal/admin", host)
	return http.Post(target, "application/json", nil)
}
