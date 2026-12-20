package fixture

import (
	"context"
	"net/http"
	"os/exec"
)

func runTool(ctx context.Context, r *http.Request) error {
	tool := r.FormValue("tool")
	return exec.CommandContext(ctx, tool, "--check").Run()
}
