package fixture

import "os/exec"

func repoStatus() ([]byte, error) {
	return exec.Command("git", "status", "--porcelain").Output()
}
