package fixture
func Notify(users []string) {
	for i, user := range users {
		go func(i int, user string) { send(i, user) }(i, user)
	}
}
