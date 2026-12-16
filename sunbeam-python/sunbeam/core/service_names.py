# SPDX-FileCopyrightText: 2026 - Canonical Ltd
# SPDX-License-Identifier: Apache-2.0
"""Curated service-name mapping for policy overrides.

Operators name services with short, familiar aliases (``compute``,
``network``, ``image``) instead of raw Juju application names.  This module
resolves either form to the application name deployed in the OpenStack model
and gives a stable display name for CLI output.
"""

# Curated alias -> Juju application name in the OpenStack model.  The 18 API
# charms that support the ``policy-override`` resource are covered here.
SERVICE_ALIASES: dict[str, str] = {
    "compute": "nova",
    "network": "neutron",
    "image": "glance",
    "identity": "keystone",
    "block-storage": "cinder",
    "object-storage": "swift",
    "orchestration": "heat",
    "dns": "designate",
    "baremetal": "ironic",
    "load-balancer": "octavia",
    "key-manager": "barbican",
    "telemetry": "aodh",
    "shared-file-systems": "manila",
    "container-infra": "magnum",
    "monitoring": "gnocchi",
    "rating": "cloudkitty",
    "placement": "placement",
    "instance-ha": "masakari",
    "optimization": "watcher",
}

_APP_TO_ALIAS: dict[str, str] = {app: alias for alias, app in SERVICE_ALIASES.items()}


def resolve_service(service: str) -> str:
    """Resolve a curated alias or raw application name to its Juju app name.

    An unknown name is passed through unchanged, so a raw Juju application
    name keeps working.
    """
    return SERVICE_ALIASES.get(service, service)


def service_alias(app: str) -> str | None:
    """Return the curated alias for an application, or ``None``."""
    return _APP_TO_ALIAS.get(app)


def display_name(app: str) -> str:
    """Return the label for an application in CLI output."""
    alias = _APP_TO_ALIAS.get(app)
    return f"{alias} ({app})" if alias else app
