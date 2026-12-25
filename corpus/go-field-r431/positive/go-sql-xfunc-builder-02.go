package fixture

import "strings"

func execStatement(stmt string) {
	db.Exec(stmt)
}

func purgeDocs(keyword string) {
	var cond strings.Builder
	cond.WriteString("DELETE FROM docs WHERE title LIKE '%" + keyword + "%'")
	execStatement(cond.String())
}
