package fixture

import (
	"net/http"
	"net/url"
)

func fetchPreview(target string) (*http.Response, error) {
	return http.Get(target)
}

func previewHandler(w http.ResponseWriter, r *http.Request) {
	raw := r.FormValue("url")
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Host != "api.example.com" {
		http.Error(w, "host not allowed", http.StatusBadRequest)
		return
	}
	resp, err := fetchPreview(parsed.String())
	if err != nil {
		http.Error(w, "fetch failed", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	w.WriteHeader(resp.StatusCode)
}
