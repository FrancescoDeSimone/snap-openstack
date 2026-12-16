# SPDX-FileCopyrightText: 2026 - Canonical Ltd
# SPDX-License-Identifier: Apache-2.0
"""Policy impact advisories for services with sharp policy edges.

A policy override can lock operators out of a service or hide resources.
The advisories warn about the sharpest ones before an override is applied
and when it is shown.  Text is data-driven: keyed by Juju application name.
"""

from typing import TYPE_CHECKING

from sunbeam.core.service_names import resolve_service

if TYPE_CHECKING:
    from rich.console import Console

_ADVISORIES: dict[str, tuple[str, ...]] = {
    "neutron": (
        "Restricting create_subnet to role:admin stops tenant projects from "
        "creating subnets.",
        "Restricting rule creation or deletion to admin limits tenant "
        "self-service security groups.",
    ),
    "glance": (
        "Making images admin-only (visibility/deletion) hides operator "
        "images from tenants; check public image consumers first.",
        "Restricting delete_image to admin can block image lifecycle "
        "cleanup run by automation.",
    ),
    "nova": (
        "Restricting server actions to admin can break tenant self-service "
        "and lifecycle operations such as resize and rebuild.",
        "Admin-only visibility rules can hide instances an operator must still manage.",
    ),
}


def advisories_for(service: str) -> tuple[str, ...]:
    """Return the advisory lines for a service alias or application name."""
    return _ADVISORIES.get(resolve_service(service), ())


def print_advisories(console: "Console", service: str) -> None:
    """Print the advisory lines for a service, if any."""
    for line in advisories_for(service):
        console.print(f"[yellow]advisory:[/yellow] {line}")
