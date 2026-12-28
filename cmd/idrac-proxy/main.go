// Command idrac-proxy verifies Cloudflare Access JWTs and proxies to iDRAC.
package main

import (
	"log/slog"
	"os"

	"github.com/agoodkind/idrac-proxy/internal/app"
)

func main() {
	slog.Info("starting idrac-proxy")
	os.Exit(app.Main())
}
