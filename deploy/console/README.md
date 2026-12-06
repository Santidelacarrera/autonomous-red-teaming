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

## JOSE migration pin (2026-12-05)

The standard PKI module previously brought in `go-jose/v3` through
`smallstep/certificates` and `go.step.sm/crypto/jose`. Upstream migrated the linked
JOSE types together in [certificates PR #2848](https://github.com/smallstep/certificates/pull/2848),
and Caddy adopted that migration in [PR #8368](https://github.com/caddyserver/caddy/pull/8368).
This build keeps Caddy **2.11.9 and all its standard modules**, selecting the reviewed
certificates merge commit `6d5a251fbe010383c93ead1ab451a329986b80ca` as
`v0.30.3-0.20261105213751-6d5a251fbe01`, plus released crypto `0.92.1` and JOSE v4
`4.1.9`. This uses Go's normal minimum-version selection, without replacing a v3
import path with v4 or excluding the PKI module.

The certificates pin is a temporary pre-release dependency. Replace it with a stable
release containing that migration after repeating build, configuration, runtime and
image checks; do not float to `master`. Existing OpenTelemetry `1.47.0`, `x/crypto`
`0.59.0`, `compress` `1.20.2` and `x/net` `0.62.0` security pins remain selected.
Dependabot now checks this module directory weekly, including indirect dependencies,
groups minor/patch updates and limits open version-update PRs to five. These are reviewable
proposals, not automatic merges; the pinned graph and image still need the CI gates.
Local compilation and module inspection do not substitute for the final image scan
or prove that all advisories are absent. See the dated
[security disposition](../../docs/mvp-security-disposition.md).

Local verification on 2026-12-05 passed `go mod verify`, a read-only/offline native
Windows build with Go `1.27.3`, and both repository Caddyfile validations. Module and
binary metadata contain no JOSE v3; PKI and its internal issuer remain registered.
A fresh loopback HTTPS fixture successfully issued/served an internal certificate
and verified it using that fixture's CA. `skip_install_trust` kept the OS trust store
unchanged; the owned temporary CA and process were removed afterwards. This is not
the Linux container/read-only deployment check, which hosted CI must still perform.

Verification must cover both Caddyfiles under the deployed non-root/read-only settings,
TLS termination, authenticated API proxying, static assets, readiness blocking and the
simulation approval lifecycle. The 2026-12-03 local evidence is in
[launch-validation](../../docs/launch-validation.md). Further dependency updates still
need their own compatibility and vulnerability checks.
