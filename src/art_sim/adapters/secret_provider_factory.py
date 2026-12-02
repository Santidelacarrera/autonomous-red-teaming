"""Build the configured external secret provider from environment variables.

One place for the API composition root and the migration/retention scripts, so a provider name
that one of them accepts is never silently replaced by another provider in the other.
"""

from __future__ import annotations

import os
from pathlib import Path

from art_sim.domain.exceptions import ConfigurationError
from art_sim.security.secrets import ExternalSecretProvider


def secret_provider_from_environment(
    provider_name: str, *, default_secrets_dir: str | None = None
) -> ExternalSecretProvider:
    """Return the provider named by ``ART_SECRET_PROVIDER``; unknown names fail closed."""
    if provider_name == "mounted":
        from art_sim.adapters.mounted_secret_provider import MountedSecretsProvider

        secrets_dir = os.environ.get("ART_SECRETS_DIR") or default_secrets_dir
        if not secrets_dir:
            raise ConfigurationError("ART_SECRETS_DIR is required for ART_SECRET_PROVIDER=mounted")
        return MountedSecretsProvider(Path(secrets_dir))
    if provider_name == "aws_secrets_manager":
        from art_sim.adapters.aws_secrets_manager_provider import AwsSecretsManagerProvider

        region = os.environ.get("AWS_REGION") or os.environ.get("AWS_DEFAULT_REGION")
        if not region:
            raise ConfigurationError("AWS_REGION is required for ART_SECRET_PROVIDER=aws_secrets_manager")
        return AwsSecretsManagerProvider.from_region(region)
    if provider_name == "hashicorp_vault":
        from art_sim.adapters.vault_secret_provider import VaultSecretProvider

        vault_addr = os.environ.get("VAULT_ADDR")
        vault_token = os.environ.get("VAULT_TOKEN")
        if not vault_addr or not vault_token:
            raise ConfigurationError("VAULT_ADDR and VAULT_TOKEN are required for ART_SECRET_PROVIDER=hashicorp_vault")
        return VaultSecretProvider.from_url(
            vault_addr, vault_token, mount_point=os.environ.get("VAULT_KV_MOUNT", "secret")
        )
    raise ConfigurationError(f"Unsupported ART_SECRET_PROVIDER: {provider_name!r}")
