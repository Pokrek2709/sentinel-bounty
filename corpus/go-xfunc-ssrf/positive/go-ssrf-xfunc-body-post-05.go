package fixture

import (
	"io"
	"net/http"
	"strings"
)

func postTo(target string) (*http.Response, error) {
	return http.Post(target, "application/json", strings.NewReader("{}"))
}

func webhookHandler(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, "read failed", http.StatusBadRequest)
		return
	}
	resp, err := postTo(string(body))
	if err != nil {
		http.Error(w, "fetch failed", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	w.WriteHeader(resp.StatusCode)
}
