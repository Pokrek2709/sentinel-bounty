package fixture

func runReport(query string) {
	db.Query(query)
}

func nightly() {
	runReport("SELECT * FROM reports WHERE archived = 1")
}
