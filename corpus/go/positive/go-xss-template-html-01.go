package fixture

import (
	"html/template"
	"net/http"
)

func profileBio(r *http.Request) template.HTML {
	return template.HTML(r.FormValue("bio"))
}
