package fixture

import "net/http"

func serveUpload(w http.ResponseWriter, r *http.Request) {
	http.ServeFile(w, r, "/var/data/uploads/"+r.FormValue("name"))
}
