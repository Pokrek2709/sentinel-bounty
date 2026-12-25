package fixture

func findRef(refs []Reference, id string) *Reference {
	var found *Reference
	for i := range refs {
		if refs[i].ID == id {
			found = &refs[i]
			break
		}
	}
	return found
}
