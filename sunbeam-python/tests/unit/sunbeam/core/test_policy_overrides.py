# SPDX-FileCopyrightText: 2026 - Canonical Ltd
# SPDX-License-Identifier: Apache-2.0

import hashlib
import json
from io import StringIO
from pathlib import Path
from unittest.mock import Mock, patch

import jubilant
import pytest
from rich.console import Console

from sunbeam.clusterd.service import ConfigItemNotFoundException
from sunbeam.core import policy_overrides as po
from sunbeam.core.juju import (
    ActionFailedException,
    ApplicationNotFoundException,
    JujuException,
    JujuWaitException,
)

SAMPLE_POLICY = "get_image: role:admin\n"


class FakeCluster:
    def __init__(self):
        self.store = {}

    def get_config(self, key):
        if key not in self.store:
            raise ConfigItemNotFoundException()
        return self.store[key]

    def update_config(self, key, value):
        self.store[key] = value


class FakeClient:
    def __init__(self):
        self.cluster = FakeCluster()


@pytest.fixture()
def client():
    return FakeClient()


class TestContentSha:
    def test_differs_on_content(self):
        base = po.content_sha256(SAMPLE_POLICY)
        assert base != po.content_sha256(SAMPLE_POLICY + "\n")
        assert po.content_sha256(None) != base

    def test_matches_manual_digest(self):
        digest = hashlib.sha256()
        digest.update(SAMPLE_POLICY.encode())
        digest.update(b"\0")
        assert po.content_sha256(SAMPLE_POLICY) == digest.hexdigest()


class TestStore:
    def test_read_overrides_missing(self, client):
        assert po.read_overrides(client) == {}

    def test_read_overrides_unparseable(self, client):
        """A store value nothing can read must not break every command."""
        with patch(
            "sunbeam.core.policy_overrides.read_config", side_effect=ValueError("x")
        ):
            assert po.read_overrides(client) == {}

    def test_read_overrides_not_a_mapping(self, client):
        for value in ({"overrides": ["nope"]}, ["nope"]):
            with patch("sunbeam.core.policy_overrides.read_config", return_value=value):
                assert po.read_overrides(client) == {}

    def test_set_get_remove(self, client):
        record = po.make_record(SAMPLE_POLICY)
        po.set_override(client, "glance", record)

        assert po.get_override(client, "glance") == record
        assert list(po.read_overrides(client)) == ["glance"]

        po.remove_override(client, "glance")
        assert po.read_overrides(client) == {}

    def test_get_missing_raises(self, client):
        with pytest.raises(po.ConfigOverridesError, match="no policy override"):
            po.get_override(client, "glance")

    def test_remove_missing_raises(self, client):
        with pytest.raises(po.ConfigOverridesError, match="no policy override"):
            po.remove_override(client, "glance")

    def test_make_record_policy_only(self):
        record = po.make_record(SAMPLE_POLICY)
        assert "config" not in record
        assert record["policy"] == SAMPLE_POLICY
        assert "enabled" not in record


class TestValidationResult:
    def test_parse_validation_result(self):
        result = po.parse_validation_result(
            {
                "valid": "true",
                "summary": "all good",
                "errors": "[]",
                "warnings": '["w1"]',
                "checks": '{"syntax": true}',
                "details": '{"rules": 3}',
                "log": "some log",
            }
        )
        assert result.valid is True
        assert result.summary == "all good"
        assert result.errors == []
        assert result.warnings == ["w1"]
        assert result.checks == {"syntax": True}
        assert result.details == {"rules": 3}
        assert result.log == "some log"

    def test_parse_validation_result_invalid(self):
        result = po.parse_validation_result(
            {
                "valid": False,
                "errors": '["bad"]',
                "warnings": None,
                "checks": None,
            }
        )
        assert result.valid is False
        assert result.errors == ["bad"]
        assert result.warnings == []
        assert result.checks == {}
        assert result.summary == ""


def _mock_jhelper():
    jhelper = Mock()
    jhelper.get_application_resources.return_value = [
        {"name": "policy-override", "type": "file"},
    ]
    jhelper.get_leader_unit.return_value = "glance/0"
    jhelper.run_action.return_value = {
        "valid": "true",
        "errors": "[]",
        "warnings": "[]",
        "checks": "{}",
    }
    return jhelper


class TestValidateOverrides:
    def test_validate_overrides(self):
        jhelper = _mock_jhelper()

        result = po.validate_overrides(jhelper, "glance", "value")

        assert result.valid is True
        jhelper.get_application_resources.assert_called_once_with(
            "glance", po.OPENSTACK_MODEL
        )
        jhelper.get_leader_unit.assert_called_once_with("glance", po.OPENSTACK_MODEL)
        jhelper.run_action.assert_called_once_with(
            "glance/0",
            po.OPENSTACK_MODEL,
            "validate-policy-overrides",
            {"content": "value"},
        )

    def test_validate_overrides_failed_action_is_a_verdict(self):
        """The charm fails the action for a rejected payload; keep the verdict."""
        jhelper = _mock_jhelper()
        jhelper.run_action.side_effect = ActionFailedException(
            "task error: Task 812: status 'failed', return code 0, "
            "details: Message: not a known rule",
            results={
                "valid": "false",
                "errors": '["get_nope is not a known rule"]',
                "warnings": "[]",
                "checks": '{"schema": "failed"}',
            },
        )

        result = po.validate_overrides(jhelper, "glance", "value")

        assert result.valid is False
        assert result.errors == ["get_nope is not a known rule"]
        assert result.checks == {"schema": "failed"}

    def test_validate_overrides_failed_action_without_verdict_raises(self):
        jhelper = _mock_jhelper()
        jhelper.run_action.side_effect = ActionFailedException(
            "task error: Task 812: status 'failed', return code 1, "
            "details: Message: exit status 1"
        )

        with pytest.raises(ActionFailedException, match="exit status 1"):
            po.validate_overrides(jhelper, "glance", "value")

    def test_validate_overrides_charm_unsupported(self):
        jhelper = _mock_jhelper()
        jhelper.get_application_resources.return_value = []

        with pytest.raises(po.ConfigOverridesError, match="policy-override"):
            po.validate_overrides(jhelper, "glance", "value")
        jhelper.run_action.assert_not_called()

    def test_validate_overrides_app_not_deployed(self):
        jhelper = _mock_jhelper()
        jhelper.get_application_resources.side_effect = JujuException("gone")

        with pytest.raises(po.ConfigOverridesError, match="not deployed"):
            po.validate_overrides(jhelper, "glance", "value")
        jhelper.run_action.assert_not_called()

    def test_check_charm_support_names_missing_resource(self):
        jhelper = _mock_jhelper()
        jhelper.get_application_resources.return_value = [
            {"name": "custom-theme", "type": "file"},
        ]

        with pytest.raises(po.ConfigOverridesError, match="policy-override"):
            po.check_charm_support(jhelper, "glance")

    def test_check_charm_support_missing_application(self):
        """``juju resources`` reports a missing app like a charm without them."""
        jhelper = _mock_jhelper()
        jhelper.get_application_resources.side_effect = json.JSONDecodeError(
            "Expecting value", "", 0
        )
        jhelper.get_application.side_effect = ApplicationNotFoundException("gone")

        with pytest.raises(po.ConfigOverridesError, match="is not deployed in model"):
            po.check_charm_support(jhelper, "nope")

    def test_check_charm_support_without_resources_listing(self):
        """A charm that declares no resources prints nothing, not JSON."""
        jhelper = _mock_jhelper()
        jhelper.get_application_resources.side_effect = json.JSONDecodeError(
            "Expecting value", "", 0
        )

        with pytest.raises(po.ConfigOverridesError, match="policy-override"):
            po.check_charm_support(jhelper, "glance")

    def test_validate_overrides_action_missing(self):
        """A unit without the action cannot judge the override: say so."""
        jhelper = _mock_jhelper()
        jhelper.run_action.side_effect = ValueError(
            "action 'validate-policy-overrides' not defined or unit "
            "'glance/0' not found"
        )

        with pytest.raises(po.ConfigOverridesError, match="not defined"):
            po.validate_overrides(jhelper, "glance", "value")

    def test_validate_overrides_action_timeout(self):
        jhelper = _mock_jhelper()
        jhelper.run_action.side_effect = TimeoutError("timed out waiting for action")

        with pytest.raises(po.ConfigOverridesError, match="did not finish in time"):
            po.validate_overrides(jhelper, "glance", "value")


class TestGetAppliedOverrides:
    def test_get_applied_overrides(self):
        jhelper = _mock_jhelper()
        jhelper.run_action.return_value = {"applied": '["glance.conf"]'}

        applied = po.get_applied_overrides(jhelper, "glance")

        assert applied == ["glance.conf"]
        jhelper.run_action.assert_called_once_with(
            "glance/0", po.OPENSTACK_MODEL, "get-policy-overrides", {}
        )

    def test_get_applied_overrides_without_action(self):
        jhelper = _mock_jhelper()
        jhelper.run_action.return_value = {}

        assert po.get_applied_overrides(jhelper, "glance") == []


class TestApplyOverrides:
    def test_apply_overrides(self):
        jhelper = _mock_jhelper()

        result = po.apply_overrides(jhelper, "glance")

        assert result.valid is True
        jhelper.run_action.assert_called_once_with(
            "glance/0", po.OPENSTACK_MODEL, "apply-policy-overrides", {}
        )
        jhelper.wait_until_desired_status.assert_called_once_with(
            po.OPENSTACK_MODEL,
            ["glance"],
            status=["active", "blocked"],
            agent_status=["idle"],
            timeout=po.APPLY_SETTLE_TIMEOUT,
        )

    def test_apply_overrides_verdict_from_failed_action_is_final(self):
        """A rejected override arrives on the failed task and is final."""
        jhelper = _mock_jhelper()
        jhelper.run_action.side_effect = ActionFailedException(
            "task error: Task 900: status 'failed', return code 0, "
            "details: Message: bad value",
            results={
                "valid": "false",
                "errors": '["bad value"]',
                "warnings": "[]",
                "checks": "{}",
            },
        )

        result = po.apply_overrides(jhelper, "glance")

        assert result.valid is False
        assert result.errors == ["bad value"]
        assert jhelper.run_action.call_count == 1

    def test_apply_overrides_still_runs_when_settle_times_out(self):
        """A slow settle is a warning: the action still decides."""
        jhelper = _mock_jhelper()
        jhelper.run_action.return_value = {
            "valid": "false",
            "errors": '["bad value"]',
            "warnings": "[]",
            "checks": "{}",
        }
        jhelper.wait_until_desired_status.side_effect = JujuWaitException("timeout")

        result = po.apply_overrides(jhelper, "glance")

        assert result.valid is False
        assert result.errors == ["bad value"]
        assert jhelper.run_action.call_count == 1

    def test_apply_overrides_raises_unknown_failure_verbatim(self):
        jhelper = _mock_jhelper()
        jhelper.run_action.side_effect = ActionFailedException(
            "task error: Task 671: status 'failed', return code 1, "
            "details: Message: exit status 1"
        )

        with pytest.raises(ActionFailedException) as excinfo:
            po.apply_overrides(jhelper, "glance")

        assert str(excinfo.value) == (
            "task error: Task 671: status 'failed', return code 1, "
            "details: Message: exit status 1"
        )
        assert jhelper.run_action.call_count == 1
        assert jhelper.wait_until_desired_status.call_count == 1


class TestAttachOverrides:
    def _jhelper(self):
        jhelper = Mock()
        jhelper.get_application_resources.return_value = [
            {"name": "policy-override", "type": "file"},
        ]
        attached = {}

        def _capture(app, model, resource, path):
            attached[resource] = (Path(path).name, Path(path).read_text())

        jhelper.attach_resource.side_effect = _capture
        return jhelper, attached

    def test_attaches_policy_content(self):
        jhelper, attached = self._jhelper()

        po.attach_overrides(jhelper, "glance", SAMPLE_POLICY)

        assert attached == {"policy-override": ("override.yaml", SAMPLE_POLICY)}

    def test_attaches_empty_file_to_clear(self):
        jhelper, attached = self._jhelper()

        po.attach_overrides(jhelper, "glance", None)

        assert attached == {"policy-override": ("override.yaml", "")}

    def test_policy_resource_required(self):
        jhelper, _attached = self._jhelper()
        jhelper.get_application_resources.return_value = []

        with pytest.raises(po.ConfigOverridesError, match="policy-override"):
            po.attach_overrides(jhelper, "glance", SAMPLE_POLICY)
        jhelper.attach_resource.assert_not_called()

    def test_attach_failure_reported(self):
        """A refused attach is a clean error, not a raw juju CLIError."""
        jhelper, _attached = self._jhelper()
        jhelper.attach_resource.side_effect = jubilant.CLIError(
            1, ["juju", "attach-resource"], stderr="ERROR resource not found"
        )

        with pytest.raises(po.ConfigOverridesError, match="could not attach"):
            po.attach_overrides(jhelper, "glance", SAMPLE_POLICY)


class TestValidateStoredOverrides:
    def _deployment(self, client):
        deployment = Mock()
        deployment.get_client.return_value = client
        deployment.juju_controller = "controller"
        return deployment

    def _seed(self, client, app, policy=SAMPLE_POLICY):
        po.set_override(client, app, po.make_record(policy))

    @patch("sunbeam.core.policy_overrides.JujuHelper")
    @patch("sunbeam.core.policy_overrides.validate_overrides")
    def test_validates_every_stored_override(self, validate, _jhelper, client):
        self._seed(client, "glance")
        self._seed(client, "keystone")
        validate.return_value = po.ValidationResult(valid=True)

        assert po.validate_stored_overrides(self._deployment(client)) == []
        assert [call.args[1] for call in validate.call_args_list] == [
            "glance",
            "keystone",
        ]

    @patch("sunbeam.core.policy_overrides.JujuHelper")
    @patch("sunbeam.core.policy_overrides.validate_overrides")
    def test_reports_service_errors(self, validate, _jhelper, client):
        self._seed(client, "glance")
        validate.return_value = po.ValidationResult(
            valid=False, errors=["unknown policy rules: get_images"]
        )

        failures = po.validate_stored_overrides(self._deployment(client))
        assert failures == [("glance", ["unknown policy rules: get_images"])]

    @patch("sunbeam.core.policy_overrides.JujuHelper")
    @patch("sunbeam.core.policy_overrides.validate_overrides")
    def test_reports_action_failures(self, validate, _jhelper, client):
        self._seed(client, "glance")
        validate.side_effect = po.ConfigOverridesError("no leader unit")

        failures = po.validate_stored_overrides(self._deployment(client))
        assert failures == [("glance", ["no leader unit"])]

    @patch("sunbeam.core.policy_overrides.JujuHelper")
    @patch("sunbeam.core.policy_overrides.validate_overrides")
    def test_empty_store_passes(self, validate, _jhelper, client):
        assert po.validate_stored_overrides(self._deployment(client)) == []
        validate.assert_not_called()


class TestCheckStaleOverrides:
    def _console(self) -> Console:
        return Console(file=StringIO(), force_terminal=False, width=200)

    @patch("sunbeam.core.policy_overrides.validate_stored_overrides")
    def test_raises_before_the_change(self, validate):
        validate.return_value = [("glance", ["unknown policy rules: get_images"])]
        console = self._console()

        with pytest.raises(po.ConfigOverridesError, match="glance"):
            po.check_stale_overrides(Mock(), console, fail=True)

        assert "get_images" in console.file.getvalue()

    @patch("sunbeam.core.policy_overrides.validate_stored_overrides")
    def test_warns_after_the_change(self, validate):
        validate.return_value = [("glance", ["unknown policy rules: get_images"])]
        console = self._console()

        po.check_stale_overrides(Mock(), console, fail=False)

        output = console.file.getvalue()
        assert "no longer validates" in output
        assert "cluster policy show glance" in output

    @patch("sunbeam.core.policy_overrides.validate_stored_overrides")
    def test_silent_when_everything_validates(self, validate):
        validate.return_value = []
        console = self._console()

        po.check_stale_overrides(Mock(), console, fail=True)

        assert console.file.getvalue() == ""
