package fixture

import "net/http"

type previewService struct{}

func (s previewService) fetch(target string) (*http.Response, error) {
	return http.Get(target)
}

type ginContext struct{}

func (c *ginContext) Query(name string) string { return "" }

func preview(c *ginContext) {
	svc := previewService{}
	resp, err := svc.fetch(c.Query("url"))
	if err == nil {
		resp.Body.Close()
	}
}
