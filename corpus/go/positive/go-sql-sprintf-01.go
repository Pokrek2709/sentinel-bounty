package fixture

import (
	"database/sql"
	"fmt"
	"net/http"
)

func searchUsers(db *sql.DB, r *http.Request) (*sql.Rows, error) {
	name := r.URL.Query().Get("name")
	query := fmt.Sprintf("SELECT id FROM users WHERE name = '%s'", name)
	return db.Query(query)
}
