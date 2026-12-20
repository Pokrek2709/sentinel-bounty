package fixture
type registry struct { sessions map[string]int }
func (r *registry) Touch(id string) {
	go func() { r.sessions[id]++ }()
}
func (r *registry) Count(id string) int { return r.sessions[id] }
