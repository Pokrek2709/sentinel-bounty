package fixture

import (
	"errors"
	"net/http"
	"net/url"
	"slices"
)

var upstreamHosts = []string{"api.example.com", "cdn.example.com"}

func fetchChecked(raw string) (*http.Response, error) {
	parsed, err := url.Parse(raw)
	if err != nil || !slices.Contains(upstreamHosts, parsed.Host) {
		return nil, errors.New("host not allowed")
	}
	return http.Get(raw)
}

func previewHandler(w http.ResponseWriter, r *http.Request) {
	resp, err := fetchChecked(r.FormValue("url"))
	if err != nil {
		http.Error(w, "fetch failed", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	w.WriteHeader(resp.StatusCode)
}
