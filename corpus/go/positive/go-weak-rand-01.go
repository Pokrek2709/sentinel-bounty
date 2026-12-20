package fixture

import (
	"fmt"
	"math/rand"
)

func sessionToken() string {
	return fmt.Sprintf("sess-%d", rand.Intn(1000000))
}
