package fixture

import (
	"net/http"
	"os/exec"
)

func pingHost(r *http.Request) ([]byte, error) {
	host := r.FormValue("host")
	return exec.Command("sh", "-c", "ping -c1 "+host).Output()
}
