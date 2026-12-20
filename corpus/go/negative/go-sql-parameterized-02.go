package fixture

import (
	"context"
	"database/sql"
	"fmt"
	"log"
	"net/http"
)

func deleteUser(ctx context.Context, db *sql.DB, r *http.Request) error {
	id := r.FormValue("id")
	log.Printf("%s", fmt.Sprintf("deleting user %s", id))
	_, err := db.ExecContext(ctx, "DELETE FROM users WHERE id = ?", id)
	return err
}
