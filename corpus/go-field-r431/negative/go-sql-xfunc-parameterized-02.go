package fixture

func runReport(query string, owner string) {
	db.Query(query, owner)
}

func reportHandler(owner string) {
	runReport("SELECT * FROM reports WHERE owner = ?", owner)
}
