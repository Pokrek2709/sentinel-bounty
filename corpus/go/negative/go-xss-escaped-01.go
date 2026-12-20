package fixture

import (
	"html/template"
	"net/http"
)

var profilePage = template.Must(template.New("profile").Parse("<div>{{.Bio}}</div>"))

func profile(w http.ResponseWriter, r *http.Request) error {
	return profilePage.Execute(w, map[string]string{"Bio": r.FormValue("bio")})
}
