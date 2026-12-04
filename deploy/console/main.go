// Caddy's documented custom entrypoint; retain the upstream standard modules.
// See https://caddyserver.com/docs/build and caddyserver/caddy cmd/caddy/main.go.
package main

import (
	_ "time/tzdata"

	caddycmd "github.com/caddyserver/caddy/v2/cmd"
	_ "github.com/caddyserver/caddy/v2/modules/standard"
)

func main() {
	caddycmd.Main()
}
