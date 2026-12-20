package fixture
func Notify(users []string) {
	for i, user := range users {
		go func() { send(i, user) }()
	}
}
