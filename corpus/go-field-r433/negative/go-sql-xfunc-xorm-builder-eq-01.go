package fixture

// xorm builder predicate: parameterized by construction.
// The caller passes builder.Or(builder.Like{...}) whose bound
// value was formatted beforehand; the helper sink argument is
// builder.Eq{...}.And(cond). Values are bound arguments, not
// a string query (r433 Gitea sweep, models/repo/release.go).
func unsetLatest(ctx context.Context, repo *Repository, releaseID int64) error {
	pin := fmt.Sprintf(`"LatestReleaseID":%d`, releaseID)
	return setLatest(ctx, repo, 0, builder.Or(builder.Like{"config", pin + ","}, builder.Like{"config", pin + "}"}))
}

func setLatest(ctx context.Context, repo *Repository, releaseID int64, cond builder.Cond) error {
	_, err := db.GetEngine(ctx).Where(builder.Eq{"repo_id": repo.ID, "type": unit.TypeReleases}.And(cond)).
		Cols("config").Update(&RepoUnit{})
	return err
}
