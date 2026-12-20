package fixture

import "crypto/tls"

func clientTLSConfig() *tls.Config {
	return &tls.Config{InsecureSkipVerify: false, MinVersion: tls.VersionTLS12}
}
