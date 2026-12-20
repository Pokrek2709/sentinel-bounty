package fixture

import (
	"math/rand"
	"time"
)

func oneTimeCode() int32 {
	rand.Seed(time.Now().UnixNano())
	return rand.Int31n(900000) + 100000
}
