package fixture

func findRef(refs []Reference, id string) *Reference {
	var found *Reference
	for _, ref := range refs {
		if ref.ID == id {
			found = &ref
			break
		}
	}
	return found
}
