package fixture

import "crypto/tls"

func pinnedTLSConfig(host string) *tls.Config {
	// Never set InsecureSkipVerify: true here; verification stays on.
	return &tls.Config{ServerName: host, MinVersion: tls.VersionTLS13}
}
