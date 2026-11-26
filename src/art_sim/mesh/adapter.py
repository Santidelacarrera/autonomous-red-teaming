"""Execution-plane adapter port and the in-memory *lab fixture* adapter.

An adapter exposes four bounded, typed operations on one organization's assets. It has no
shell, no arbitrary-resource access and no way to widen its own scope. ``LabConfigAdapter`` is
a fixture for demos and tests only: it never touches real infrastructure.
"""

from __future__ import annotations

from copy import deepcopy
from typing import Protocol
from uuid import uuid4

from art_sim.mesh.models import Config, Scalar


class AdapterError(Exception):
    """Unknown asset/snapshot or cross-tenant access."""


class ConfigAdapter(Protocol):
    organization_id: str

    def environment_of(self, asset_id: str) -> str: ...
    def read(self, asset_id: str) -> Config: ...
    def snapshot(self, asset_id: str) -> str: ...
    def compare_and_set(self, asset_id: str, key: str, expected: Scalar, new: Scalar) -> bool: ...
    def restore_key(self, snapshot_id: str, key: str) -> None: ...


class LabConfigAdapter:
    """LAB FIXTURE: assets are dictionaries held in memory for one organization."""

    def __init__(self, organization_id: str, assets: dict[str, tuple[str, Config]]) -> None:
        self.organization_id = organization_id
        self._assets = {a: (env, deepcopy(cfg)) for a, (env, cfg) in assets.items()}
        self._snapshots: dict[str, tuple[str, Config]] = {}

    def _asset(self, asset_id: str) -> tuple[str, Config]:
        try:
            return self._assets[asset_id]
        except KeyError:
            raise AdapterError("unknown asset") from None

    def environment_of(self, asset_id: str) -> str:
        return self._asset(asset_id)[0]

    def read(self, asset_id: str) -> Config:
        return deepcopy(self._asset(asset_id)[1])

    def snapshot(self, asset_id: str) -> str:
        snapshot_id = str(uuid4())
        self._snapshots[snapshot_id] = (asset_id, deepcopy(self._asset(asset_id)[1]))
        return snapshot_id

    def compare_and_set(self, asset_id: str, key: str, expected: Scalar, new: Scalar) -> bool:
        config = self._asset(asset_id)[1]
        if key not in config or config[key] != expected or type(config[key]) is not type(expected):
            return False
        config[key] = new
        return True

    def restore_key(self, snapshot_id: str, key: str) -> None:
        try:
            asset_id, saved = self._snapshots[snapshot_id]
        except KeyError:
            raise AdapterError("unknown snapshot") from None
        self._asset(asset_id)[1][key] = saved[key]

    def tamper(self, asset_id: str, key: str, value: Scalar) -> None:
        """Test hook simulating out-of-band drift or a recurring misconfiguration."""
        self._asset(asset_id)[1][key] = value
