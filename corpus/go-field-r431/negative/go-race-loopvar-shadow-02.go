package fixture

func findRef(refs []Reference, id string) *Reference {
	var found *Reference
	for _, ref := range refs {
		ref := ref
		if ref.ID == id {
			found = &ref
		}
	}
	return found
}
