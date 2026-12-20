package fixture

import "crypto/tls"

func clientTLSConfig() *tls.Config {
	return &tls.Config{InsecureSkipVerify: true}
}
