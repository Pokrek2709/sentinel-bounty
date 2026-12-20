package fixture

import (
	"net/http"
	"os"
	"path/filepath"
)

func download(baseDir string, r *http.Request) ([]byte, error) {
	name := r.URL.Query().Get("file")
	return os.ReadFile(filepath.Join(baseDir, name))
}
