package fixture

import (
	"database/sql"
	"net/http"
)

func searchUsers(db *sql.DB, r *http.Request) (*sql.Rows, error) {
	name := r.URL.Query().Get("name")
	return db.Query("SELECT id FROM users WHERE name = $1", name)
}
