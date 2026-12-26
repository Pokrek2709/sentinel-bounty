package fixture

type group struct {
	ID   string
	Name string
}

type view struct {
	ID *string
}

// Field address through a pointer range element points into
// the heap object, not the loop variable (r432 sweep shape).
func views(groups []*group) []*view {
	out := []*view{}
	for _, g := range groups {
		v := &view{}
		v.ID = &g.ID
		out = append(out, v)
	}
	return out
}
