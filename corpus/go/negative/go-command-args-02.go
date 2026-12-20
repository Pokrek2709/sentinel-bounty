package fixture

import (
	"context"
	"os/exec"
)

func convert(ctx context.Context, inputPath, outputPath string) error {
	return exec.CommandContext(ctx, "convert", inputPath, outputPath).Run()
}
