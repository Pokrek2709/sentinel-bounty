package fixture

import (
	"math/rand"
	"time"
)

func backoffJitter() time.Duration {
	return time.Duration(rand.Intn(100)) * time.Millisecond
}
