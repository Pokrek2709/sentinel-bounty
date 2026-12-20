package fixture

import "net/http"

func validateURL(raw string) (string, bool) {
	return raw, raw != ""
}

func previewHandler(w http.ResponseWriter, r *http.Request) {
	clean, ok := validateURL(r.FormValue("url"))
	if !ok {
		http.Error(w, "host not allowed", http.StatusBadRequest)
		return
	}
	resp, err := http.Get(clean)
	if err != nil {
		http.Error(w, "fetch failed", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	w.WriteHeader(resp.StatusCode)
}
