package fixture

import "net/http"

func fetchPreview(target string) (*http.Response, error) {
	return http.Get(target)
}

func healthHandler(w http.ResponseWriter, r *http.Request) {
	resp, err := fetchPreview("https://api.example.com/health")
	if err != nil {
		http.Error(w, "fetch failed", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	w.WriteHeader(resp.StatusCode)
}
