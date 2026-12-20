package fixture

import "net/http"

func fetchPreview(target string) (*http.Response, error) {
	return http.Get(target)
}

func previewHandler(w http.ResponseWriter, r *http.Request) {
	raw := r.FormValue("url")
	resp, err := fetchPreview(raw)
	if err != nil {
		http.Error(w, "fetch failed", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	w.WriteHeader(resp.StatusCode)
}
