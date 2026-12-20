package fixture

import (
	"context"
	"database/sql"
	"net/http"
)

func deleteUser(ctx context.Context, db *sql.DB, r *http.Request) error {
	id := r.FormValue("id")
	_, err := db.ExecContext(ctx,
		"DELETE FROM users WHERE id = "+id)
	return err
}
