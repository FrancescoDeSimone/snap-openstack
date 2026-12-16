# SPDX-FileCopyrightText: 2026 - Canonical Ltd
# SPDX-License-Identifier: Apache-2.0

import json
from pathlib import Path
from unittest.mock import Mock, patch

import pytest
from click.testing import CliRunner

from sunbeam.clusterd.service import ConfigItemNotFoundException
from sunbeam.commands.policy import policy
from sunbeam.core import policy_overrides as po
from sunbeam.core.juju import ActionFailedException, JujuException

VALIDATE_OK = {
    "valid": "true",
    "errors": "[]",
    "warnings": "[]",
    "checks": "{}",
}


@pytest.fixture()
def runner():
    return CliRunner()


@pytest.fixture()
def deployment():
    d = Mock()
    d.juju_controller = "controller"
    d.juju_account = Mock()
    return d


@pytest.fixture()
def client(deployment):
    return deployment.get_client.return_value


def _empty_store(client):
    client.cluster.get_config.side_effect = ConfigItemNotFoundException()


def _seed(client, overrides):
    client.cluster.get_config.side_effect = None
    client.cluster.get_config.return_value = json.dumps({"overrides": overrides})


def _written_overrides(client):
    key, value = client.cluster.update_config.call_args.args
    assert key == po.CONFIG_FILE_OVERRIDES_KEY
    return json.loads(value)["overrides"]


@pytest.fixture()
def preflight_patch():
    with patch("sunbeam.commands.policy.run_preflight_checks") as p:
        yield p


@pytest.fixture()
def jhelper_patch():
    with patch("sunbeam.commands.policy.JujuHelper") as p:
        helper = p.return_value
        helper.get_application_resources.return_value = [
            {"name": "policy-override", "type": "file"},
        ]
        helper.get_leader_unit.return_value = "glance/0"
        helper.run_action.return_value = dict(VALIDATE_OK)
        yield p


def _capture_attaches(helper):
    attached = {}

    def _capture(app, model, resource, path):
        attached[resource] = (Path(path).name, Path(path).read_text())

    helper.attach_resource.side_effect = _capture
    return attached


def _action_calls(helper):
    return [call.args for call in helper.run_action.call_args_list]


def test_set_validates_stores_attaches_and_applies(
    runner, deployment, client, preflight_patch, jhelper_patch, tmp_path
):
    """Setting an override validates it, stores it, attaches and applies it."""
    _empty_store(client)
    policy_file = tmp_path / "glance.policy.yaml"
    policy_file.write_text("get_image: role:admin\n")
    helper = jhelper_patch.return_value
    attached = _capture_attaches(helper)

    result = runner.invoke(policy, ["set", "image", str(policy_file)], obj=deployment)

    assert result.exit_code == 0, result.output
    record = _written_overrides(client)["glance"]
    assert record["policy"] == "get_image: role:admin\n"
    assert "config" not in record
    assert "enabled" not in record
    assert record["sha256"] == po.content_sha256("get_image: role:admin\n")
    assert attached["policy-override"] == ("override.yaml", "get_image: role:admin\n")
    assert _action_calls(helper) == [
        (
            "glance/0",
            po.OPENSTACK_MODEL,
            po.VALIDATE_OVERRIDES_ACTION,
            {"content": "get_image: role:admin\n"},
        ),
        ("glance/0", po.OPENSTACK_MODEL, po.APPLY_OVERRIDES_ACTION, {}),
    ]
    assert "Stored policy override for image (glance)" in result.output
    assert "Validation succeeded." in result.output
    assert "Applied policy override for image (glance)." in result.output
    helper.wait_until_desired_status.assert_called_once()


def test_set_raw_application_name_passthrough(
    runner, deployment, client, preflight_patch, jhelper_patch, tmp_path
):
    _empty_store(client)
    policy_file = tmp_path / "custom.yaml"
    policy_file.write_text("rule: role:admin\n")

    result = runner.invoke(
        policy, ["set", "myonecloud", str(policy_file)], obj=deployment
    )

    assert result.exit_code == 0, result.output
    assert "glance" not in _written_overrides(client)
    assert "myonecloud" in _written_overrides(client)


def test_set_app_not_deployed_not_stored(
    runner, deployment, client, preflight_patch, jhelper_patch, tmp_path
):
    _empty_store(client)
    policy_file = tmp_path / "glance.policy.yaml"
    policy_file.write_text("rule: role:admin\n")
    helper = jhelper_patch.return_value
    helper.get_application_resources.side_effect = JujuException("gone")

    result = runner.invoke(policy, ["set", "image", str(policy_file)], obj=deployment)

    assert result.exit_code != 0
    assert "not deployed" in result.output
    client.cluster.update_config.assert_not_called()
    helper.attach_resource.assert_not_called()


def test_set_without_policy_resource_not_stored(
    runner, deployment, client, preflight_patch, jhelper_patch, tmp_path
):
    _empty_store(client)
    policy_file = tmp_path / "glance.policy.yaml"
    policy_file.write_text("rule: role:admin\n")
    helper = jhelper_patch.return_value
    helper.get_application_resources.return_value = [
        {"name": "custom-theme", "type": "file"},
    ]

    result = runner.invoke(policy, ["set", "image", str(policy_file)], obj=deployment)

    assert result.exit_code != 0
    assert "policy-override" in result.output
    client.cluster.update_config.assert_not_called()
    helper.attach_resource.assert_not_called()


def test_set_validation_failure_not_stored_or_attached(
    runner, deployment, client, preflight_patch, jhelper_patch, tmp_path
):
    _empty_store(client)
    policy_file = tmp_path / "glance.policy.yaml"
    policy_file.write_text("get_nope: role:admin\n")
    helper = jhelper_patch.return_value
    helper.run_action.side_effect = ActionFailedException(
        "task error: Task 812: status 'failed', return code 0, "
        "details: Message: bad policy",
        results={
            "valid": "false",
            "errors": '["get_nope is not a known rule"]',
            "warnings": "[]",
            "checks": "{}",
        },
    )

    result = runner.invoke(policy, ["set", "image", str(policy_file)], obj=deployment)

    assert result.exit_code != 0
    assert "not a known rule" in result.output
    assert "Validation failed" in result.output
    assert "not stored" in result.output
    client.cluster.update_config.assert_not_called()
    helper.attach_resource.assert_not_called()


def test_set_validation_failure_keeps_existing_override(
    runner, deployment, client, preflight_patch, jhelper_patch, tmp_path
):
    _seed(client, {"glance": po.make_record("old_rule: role:admin\n")})
    policy_file = tmp_path / "glance.policy.yaml"
    policy_file.write_text("get_nope: role:admin\n")
    helper = jhelper_patch.return_value
    helper.run_action.side_effect = ActionFailedException(
        "task error: Task 812: status 'failed', return code 0, "
        "details: Message: bad policy",
        results={
            "valid": "false",
            "errors": '["get_nope is not a known rule"]',
            "warnings": "[]",
            "checks": "{}",
        },
    )

    result = runner.invoke(policy, ["set", "image", str(policy_file)], obj=deployment)

    assert result.exit_code != 0
    client.cluster.update_config.assert_not_called()
    helper.attach_resource.assert_not_called()


def test_set_apply_failure_keeps_desired_record_and_errors(
    runner, deployment, client, preflight_patch, jhelper_patch, tmp_path
):
    _empty_store(client)
    policy_file = tmp_path / "glance.policy.yaml"
    policy_file.write_text("rule: role:admin\n")
    helper = jhelper_patch.return_value
    helper.run_action.side_effect = [
        dict(VALIDATE_OK),
        {
            "valid": "false",
            "errors": '["rejected on apply"]',
            "warnings": "[]",
            "checks": "{}",
        },
    ]

    result = runner.invoke(policy, ["set", "image", str(policy_file)], obj=deployment)

    assert result.exit_code != 0
    assert "rejected on apply" in result.output
    assert "Applying policy override for glance failed." in result.output
    record = _written_overrides(client)["glance"]
    assert record["policy"] == "rule: role:admin\n"
    assert "enabled" not in record


def test_set_prints_neutron_advisory(
    runner, deployment, client, preflight_patch, jhelper_patch, tmp_path
):
    _empty_store(client)
    policy_file = tmp_path / "neutron.policy.yaml"
    policy_file.write_text("create_subnet: role:admin\n")

    result = runner.invoke(policy, ["set", "network", str(policy_file)], obj=deployment)

    assert result.exit_code == 0, result.output
    assert "advisory:" in result.output
    assert "create_subnet" in result.output


def test_show_prints_stored_and_applied(runner, deployment, client, jhelper_patch):
    record = po.make_record("get_image: role:admin\n")
    _seed(client, {"glance": record})
    with patch("sunbeam.commands.policy.get_applied_overrides") as get_applied:
        get_applied.return_value = ["zz-policy-overrides.yaml"]
        result = runner.invoke(policy, ["show", "image"], obj=deployment)

    assert result.exit_code == 0, result.output
    assert "get_image: role:admin" in result.output
    assert "zz-policy-overrides.yaml" in result.output
    assert "enabled" not in result.output.lower()


def test_show_writes_output_file(runner, deployment, client, tmp_path):
    record = po.make_record("get_image: role:admin\n")
    _seed(client, {"glance": record})
    output = tmp_path / "out.yaml"

    result = runner.invoke(
        policy,
        ["show", "image", "--output", str(output)],
        obj=deployment,
    )

    assert result.exit_code == 0, result.output
    assert output.read_text() == "get_image: role:admin\n"


def test_show_output_write_failure_reported(runner, deployment, client, tmp_path):
    """An unwritable --output is a clean error, not a traceback."""
    _seed(client, {"glance": po.make_record("get_image: role:admin\n")})

    result = runner.invoke(
        policy,
        ["show", "image", "--output", str(tmp_path / "missing" / "out.yaml")],
        obj=deployment,
    )

    assert result.exit_code != 0
    assert "unable to write" in result.output


def test_show_missing_record(runner, deployment, client):
    _empty_store(client)

    result = runner.invoke(policy, ["show", "image"], obj=deployment)

    assert result.exit_code != 0
    assert "no policy override" in result.output


def test_show_reports_applied_query_failure(
    runner, deployment, client, jhelper_patch
):
    _seed(client, {"glance": po.make_record("get_image: role:admin\n")})
    with patch("sunbeam.commands.policy.get_applied_overrides") as get_applied:
        get_applied.side_effect = JujuException("juju unavailable")
        result = runner.invoke(policy, ["show", "image"], obj=deployment)

    assert result.exit_code == 0, result.output
    assert "get_image: role:admin" in result.output
    assert "could not query the applied policy override" in result.output


def test_show_neutron_advisory(runner, deployment, client, jhelper_patch):
    _seed(client, {"neutron": po.make_record("create_subnet: role:admin\n")})
    with patch("sunbeam.commands.policy.get_applied_overrides") as get_applied:
        get_applied.return_value = []
        result = runner.invoke(policy, ["show", "network"], obj=deployment)

    assert result.exit_code == 0, result.output
    assert "advisory:" in result.output


def test_clear_attaches_empty_applies_and_deletes(
    runner, deployment, client, preflight_patch, jhelper_patch
):
    record = po.make_record("get_image: role:admin\n")
    _seed(client, {"glance": record})
    helper = jhelper_patch.return_value
    attached = _capture_attaches(helper)

    result = runner.invoke(policy, ["clear", "image"], obj=deployment)

    assert result.exit_code == 0, result.output
    assert attached == {"policy-override": ("override.yaml", "")}
    assert (
        "glance/0",
        po.OPENSTACK_MODEL,
        po.APPLY_OVERRIDES_ACTION,
        {},
    ) in _action_calls(helper)
    assert _written_overrides(client) == {}
    assert "Cleared policy override for image (glance)." in result.output


def test_clear_missing_record(runner, deployment, client):
    _empty_store(client)

    result = runner.invoke(policy, ["clear", "image"], obj=deployment)

    assert result.exit_code != 0
    assert "no policy override" in result.output


def test_clear_apply_failure_keeps_stored_record(
    runner, deployment, client, preflight_patch, jhelper_patch
):
    _seed(client, {"glance": po.make_record("get_image: role:admin\n")})
    helper = jhelper_patch.return_value
    helper.attach_resource.return_value = None
    helper.run_action.side_effect = [
        {
            "valid": "false",
            "errors": '["clear rejected"]',
            "warnings": "[]",
            "checks": "{}",
        }
    ]

    result = runner.invoke(policy, ["clear", "image"], obj=deployment)

    assert result.exit_code != 0
    assert "clear rejected" in result.output
    assert "Clearing policy override for glance failed." in result.output
    client.cluster.update_config.assert_not_called()


def test_list_shows_records(runner, deployment, client):
    glance = po.make_record("get_image: role:admin\n")
    nova = po.make_record("resize: role:admin\n")
    _seed(client, {"glance": glance, "nova": nova})

    result = runner.invoke(policy, ["list"], obj=deployment)

    assert result.exit_code == 0, result.output
    assert "image (glance)" in result.output
    assert "compute (nova)" in result.output
    assert "Enabled" not in result.output
    assert "get_image: role:admin" not in result.output


def test_list_empty(runner, deployment, client):
    _empty_store(client)

    result = runner.invoke(policy, ["list"], obj=deployment)

    assert result.exit_code == 0, result.output
    assert "No policy overrides stored." in result.output


def test_list_rejects_output_dir_option(runner, deployment, client, tmp_path):
    _seed(client, {"glance": po.make_record("get_image: role:admin\n")})

    result = runner.invoke(
        policy, ["list", "--output-dir", str(tmp_path / "collected")], obj=deployment
    )

    assert result.exit_code == 2
    assert "No such option" in result.output
