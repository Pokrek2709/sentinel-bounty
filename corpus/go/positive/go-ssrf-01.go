package fixture

import (
	"io"
	"net/http"
)

func fetchPreview(r *http.Request) ([]byte, error) {
	url := r.FormValue("url")
	resp, err := http.Get(url)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	return io.ReadAll(resp.Body)
}
