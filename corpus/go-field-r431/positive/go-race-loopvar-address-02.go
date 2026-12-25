package fixture

type holder struct {
	current *Item
}

func pick(h *holder, items []Item, want string) {
	for _, item := range items {
		if item.Name == want {
			h.current = &item
		}
	}
}
