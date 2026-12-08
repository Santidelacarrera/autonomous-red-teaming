FROM python:3.13.18-slim-trixie@sha256:09a17cad02668ae61ece136b4fd36ac3849e14f670ebedb637ea3e15580525bc AS builder

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app
COPY requirements-runtime.lock ./
# --require-hashes enforces that every pinned dependency matches a recorded hash,
# failing the build loudly if the lock is tampered with or a hash is missing.
#
# Behind a TLS-intercepting proxy the build container does not trust the proxy CA. Supply it as a
# BuildKit *secret* (never baked into a layer):
#   docker build --secret id=ca_bundle,src=/path/to/ca-bundle.crt .
# Without the secret this step behaves exactly as before. TLS verification is never disabled.
RUN --mount=type=secret,id=ca_bundle,required=false \
    if [ -s /run/secrets/ca_bundle ]; then export PIP_CERT=/run/secrets/ca_bundle; fi \
    && python -m pip install --prefix=/install --no-compile --only-binary=:all: --require-hashes -r requirements-runtime.lock

# The build backend (hatchling) comes from a hash-locked file and the project is built with
# --no-build-isolation, so no unpinned/unhashed package is fetched while building the wheel.
COPY requirements-build.lock ./
COPY pyproject.toml README.md ./
COPY src ./src
RUN --mount=type=secret,id=ca_bundle,required=false \
    if [ -s /run/secrets/ca_bundle ]; then export PIP_CERT=/run/secrets/ca_bundle; fi \
    && python -m pip install --no-compile --require-hashes -r requirements-build.lock \
    && python -m pip install --prefix=/install --no-deps --no-compile --no-build-isolation .

FROM python:3.13.18-slim-trixie@sha256:09a17cad02668ae61ece136b4fd36ac3849e14f670ebedb637ea3e15580525bc AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

# Patch OS packages that ship with an available security fix (e.g. openssl/libssl3,
# libpcre2) before dropping privileges. This closes every Debian CVE for which an
# upstream fix exists at build time; CVEs with no published fix are governed by the
# only-fixed scan policy and the documented dispositions in .grype.yaml.
#
# OS_UPGRADE=false skips this for functional-only local builds where the Debian mirrors are not
# reachable (e.g. an egress-restricted sandbox). Such an image has NOT been patched and must never
# be released or pushed: CI and release builds always use the default (true).
ARG OS_UPGRADE=true
ARG OPENSSL_MIN_VERSION=3.5.10-1~deb13u1
RUN if [ "$OS_UPGRADE" = "true" ]; then \
        apt-get update \
        && apt-get upgrade -y --no-install-recommends \
        && for package in libssl3t64 openssl openssl-provider-legacy; do \
            dpkg --compare-versions "$(dpkg-query -W -f='${Version}' "$package")" ge "$OPENSSL_MIN_VERSION" || exit 1; \
        done \
        && apt-get clean \
        && rm -rf /var/lib/apt/lists/*; \
    fi

RUN groupadd --gid 10001 appuser \
    && useradd --no-create-home --uid 10001 --gid 10001 --shell /usr/sbin/nologin appuser \
    && mkdir -p /app/var /app/var/intel \
    && chown -R 10001:10001 /app/var

WORKDIR /app
COPY --from=builder /install /usr/local

# Operational entrypoints the Helm migration Job and retention CronJob run (`python
# scripts/run_migrations.py`, `python scripts/run_retention_job.py`). They ship in the image,
# owned by root and read-only to the application user, so the artefact that was scanned and
# attested is the same one that migrates the schema -- no second image, no host checkout.
COPY alembic.ini ./alembic.ini
COPY migrations ./migrations
COPY scripts/run_migrations.py scripts/run_retention_job.py scripts/verify_audit_log.py scripts/fetch_intel_feeds.py scripts/fetch_attack_catalog.py scripts/check_mvp_readiness.py scripts/check_pilot_deployment.py scripts/ingest_security_events.py scripts/manage_security_retention.py ./scripts/
COPY scripts/prepare_customer_onboarding.py scripts/manage_test_payments.py scripts/check_customer_acceptance.py ./scripts/
COPY scripts/run_automation.py scripts/import_ecs_events.py ./scripts/

USER appuser
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "from urllib.request import urlopen; urlopen('http://127.0.0.1:8080/health', timeout=3).read()" || exit 1

EXPOSE 8080
STOPSIGNAL SIGTERM
# Fail-closed default: the production entrypoint. Without a complete production configuration it
# refuses to start. The development composition (forgeable `Bearer development:...` tokens) must be
# requested explicitly, as docker-compose.yml does; the image never starts it by accident.
CMD ["python", "-m", "art_sim.api.serve"]
