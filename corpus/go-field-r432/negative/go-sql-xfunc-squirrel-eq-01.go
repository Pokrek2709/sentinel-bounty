package fixture

// Squirrel builder predicate: parameterized by construction.
// A same-name Get(...) call elsewhere in the file passing a
// formatted string must not taint this helper (r432 sweep).
func (s *store) Get(id string) error {
	query := s.selectQueryBuilder.Where(sq.Eq{"ID": id})
	return s.db.GetBuilder(&row{}, query)
}

func (s *store) load(name string) error {
	sql := fmt.Sprintf("SELECT * FROM t WHERE name = '%s'", name)
	return s.db.Get(&row{}, sql)
}
