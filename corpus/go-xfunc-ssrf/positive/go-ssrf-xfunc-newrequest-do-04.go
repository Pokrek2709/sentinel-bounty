package fixture

import "net/http"

var client = &http.Client{}

func fetchViaClient(target string) (*http.Response, error) {
	req, err := http.NewRequest(http.MethodGet, target, nil)
	if err != nil {
		return nil, err
	}
	return client.Do(req)
}

func importHandler(w http.ResponseWriter, r *http.Request) {
	resp, err := fetchViaClient(r.URL.Query().Get("source"))
	if err != nil {
		http.Error(w, "fetch failed", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	w.WriteHeader(resp.StatusCode)
}
