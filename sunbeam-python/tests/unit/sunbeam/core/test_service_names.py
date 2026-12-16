# SPDX-FileCopyrightText: 2026 - Canonical Ltd
# SPDX-License-Identifier: Apache-2.0

from sunbeam.core import service_names as sn


class TestResolveService:
    def test_resolves_curated_alias(self):
        assert sn.resolve_service("compute") == "nova"
        assert sn.resolve_service("network") == "neutron"
        assert sn.resolve_service("image") == "glance"

    def test_raw_application_name_passthrough(self):
        assert sn.resolve_service("glance") == "glance"
        assert sn.resolve_service("myonecloud") == "myonecloud"


class TestServiceAlias:
    def test_alias_for_application(self):
        assert sn.service_alias("nova") == "compute"
        assert sn.service_alias("glance") == "image"

    def test_none_for_unknown_application(self):
        assert sn.service_alias("myonecloud") is None


class TestDisplayName:
    def test_alias_with_application(self):
        assert sn.display_name("nova") == "compute (nova)"

    def test_bare_application_when_unknown(self):
        assert sn.display_name("myonecloud") == "myonecloud"


class TestCoverage:
    def test_covers_the_api_charms(self):
        """The curated aliases cover the 18 API charms' application names."""
        apps = {
            "aodh",
            "barbican",
            "cinder",
            "cloudkitty",
            "designate",
            "glance",
            "gnocchi",
            "heat",
            "ironic",
            "keystone",
            "magnum",
            "manila",
            "masakari",
            "neutron",
            "nova",
            "octavia",
            "placement",
            "watcher",
        }
        assert apps.issubset(set(sn.SERVICE_ALIASES.values()))
