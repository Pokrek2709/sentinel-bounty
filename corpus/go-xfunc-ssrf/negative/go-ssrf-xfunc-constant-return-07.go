package fixture

import "net/http"

func healthURL() string {
	return "https://api.example.com/health"
}

func healthHandler(w http.ResponseWriter, r *http.Request) {
	resp, err := http.Get(healthURL())
	if err != nil {
		http.Error(w, "fetch failed", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	w.WriteHeader(resp.StatusCode)
}
