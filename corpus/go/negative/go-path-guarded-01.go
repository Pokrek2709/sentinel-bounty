package fixture

import (
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
)

func download(baseDir string, r *http.Request) ([]byte, error) {
	name := r.URL.Query().Get("file")
	cleaned := filepath.Clean(filepath.Join(baseDir, name))
	if !strings.HasPrefix(cleaned, filepath.Clean(baseDir)+string(os.PathSeparator)) {
		return nil, errors.New("path escapes base directory")
	}
	return os.ReadFile(cleaned)
}
