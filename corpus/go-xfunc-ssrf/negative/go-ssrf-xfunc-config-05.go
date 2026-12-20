package fixture

import "net/http"

type config struct {
	UpstreamURL string
}

var cfg = config{UpstreamURL: "https://api.example.com"}

func fetchPreview(target string) (*http.Response, error) {
	return http.Get(target)
}

func statusHandler(w http.ResponseWriter, r *http.Request) {
	resp, err := fetchPreview(cfg.UpstreamURL)
	if err != nil {
		http.Error(w, "fetch failed", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	w.WriteHeader(resp.StatusCode)
}
