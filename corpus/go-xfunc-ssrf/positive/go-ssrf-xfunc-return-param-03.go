package fixture

import "net/http"

func buildTarget(host string) string {
	return "https://" + host + "/internal/admin"
}

func adminHandler(w http.ResponseWriter, r *http.Request) {
	host := r.Header.Get("X-Target-Host")
	resp, err := http.Head(buildTarget(host))
	if err != nil {
		http.Error(w, "fetch failed", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	w.WriteHeader(resp.StatusCode)
}
