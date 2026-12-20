package fixture

import "os"

func loadConfig(configPath string) ([]byte, error) {
	return os.ReadFile(configPath)
}
