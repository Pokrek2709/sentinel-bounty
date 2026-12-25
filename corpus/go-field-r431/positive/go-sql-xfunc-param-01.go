package fixture

func runReport(query string) {
	db.Query(query)
}

func reportHandler(name string) {
	q := "SELECT * FROM reports WHERE owner = '" + name + "'"
	runReport(q)
}
