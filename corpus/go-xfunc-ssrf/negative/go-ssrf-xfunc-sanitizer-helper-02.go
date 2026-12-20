package fixture

import (
	"errors"
	"net/http"
	"net/url"
)

var allowedHosts = map[string]bool{"api.example.com": true}

func fetchAllowed(raw string) (*http.Response, error) {
	parsed, err := url.Parse(raw)
	if err != nil || !allowedHosts[parsed.Host] {
		return nil, errors.New("host not allowed")
	}
	return http.Get(parsed.String())
}

func previewHandler(w http.ResponseWriter, r *http.Request) {
	resp, err := fetchAllowed(r.FormValue("url"))
	if err != nil {
		http.Error(w, "fetch failed", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	w.WriteHeader(resp.StatusCode)
}
