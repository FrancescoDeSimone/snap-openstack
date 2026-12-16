# SPDX-FileCopyrightText: 2026 - Canonical Ltd
# SPDX-License-Identifier: Apache-2.0

from io import StringIO

from rich.console import Console

from sunbeam.core import policy_advisories as pa


class TestAdvisoriesFor:
    def test_neutron(self):
        lines = pa.advisories_for("network")
        assert lines
        assert any("create_subnet" in line for line in lines)

    def test_glance(self):
        assert pa.advisories_for("image")

    def test_nova(self):
        assert pa.advisories_for("compute")

    def test_raw_application_name(self):
        assert pa.advisories_for("neutron") == pa.advisories_for("network")

    def test_unknown_service_is_empty(self):
        assert pa.advisories_for("swift") == ()
        assert pa.advisories_for("myonecloud") == ()


class TestPrintAdvisories:
    def _console(self) -> Console:
        return Console(file=StringIO(), force_terminal=False, width=200)

    def test_prints_each_line(self):
        console = self._console()

        pa.print_advisories(console, "network")

        output = console.file.getvalue()
        assert "advisory:" in output
        assert "create_subnet" in output

    def test_silent_without_advisories(self):
        console = self._console()

        pa.print_advisories(console, "swift")

        assert console.file.getvalue() == ""
