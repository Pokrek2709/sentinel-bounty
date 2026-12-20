package fixture

import "net/http"

func targetURL(r *http.Request) string {
	return r.URL.Query().Get("url")
}

func proxyHandler(w http.ResponseWriter, r *http.Request) {
	target := targetURL(r)
	resp, err := http.Get(target)
	if err != nil {
		http.Error(w, "fetch failed", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	w.WriteHeader(resp.StatusCode)
}
