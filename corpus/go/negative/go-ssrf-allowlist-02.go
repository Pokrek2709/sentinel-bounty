package fixture

import (
	"errors"
	"net/http"
	"net/url"
)

var allowedHosts = map[string]bool{"api.example.com": true}

func fetchAllowed(r *http.Request) (*http.Response, error) {
	raw := r.FormValue("url")
	parsed, err := url.Parse(raw)
	if err != nil || !allowedHosts[parsed.Host] {
		return nil, errors.New("host not allowed")
	}
	return http.Get(parsed.String())
}
