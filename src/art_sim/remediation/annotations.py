"""Annotation/label namespace for the Kubernetes objects this platform generates.

Kubernetes keys need a DNS-subdomain prefix. The prefix must belong to whoever owns the objects: the
generated manifests previously used a domain owned by a third party. ``.invalid`` is reserved (RFC 2606)
and can never resolve or collide with a real owner; an operator who wants their own domain changes this
one constant.
"""

from __future__ import annotations

ANNOTATION_DOMAIN = "ctem.art-sim.invalid"
