# Locked Caddy build

The official Caddy 2.11.9 binary embeds `compress v1.20.1` and `x/net v0.60.0`, affected by
[GO-2026-6865](https://pkg.go.dev/vuln/GO-2026-6865) and
[GO-2026-6860](https://pkg.go.dev/vuln/GO-2026-6860). This build keeps Caddy 2.11.9 and its
standard modules, using the [documented custom entrypoint](https://caddyserver.com/docs/build),
and selects the fixed versions `v1.20.2` and `v0.62.0` respectively.

`go.mod` locks the dependency graph and `go.sum` authenticates downloads. The builder image is
pinned by digest in `Dockerfile.console`, the toolchain cannot download a replacement, module
contents are verified, and compilation uses `-mod=readonly`, `GOPROXY=off`, `CGO_ENABLED=0`
and `-trimpath`. The runtime receives only the compiled binary; no Go toolchain ships with it.

To update, change the module versions intentionally, run `go mod tidy` in the pinned builder
with this directory mounted, inspect both lock files, then build `Dockerfile.console`.
Never replace the offline compile step with `go get ...@latest` or bypass the image gate.
Inspect `caddy build-info` in the resulting container and scan it using `.grype.yaml`.
That policy has **no advisory-specific exceptions**.

Verification must cover both Caddyfiles under the deployed non-root/read-only settings,
TLS termination, authenticated API proxying, static assets, readiness blocking and the
simulation approval lifecycle. The 2026-12-03 local evidence is in
[launch-validation](../../docs/launch-validation.md). Further dependency updates still
need their own compatibility and vulnerability checks.
