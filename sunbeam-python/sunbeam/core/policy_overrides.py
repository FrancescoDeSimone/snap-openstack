# SPDX-FileCopyrightText: 2026 - Canonical Ltd
# SPDX-License-Identifier: Apache-2.0
"""Helpers to manage per-service oslo.policy overrides.

A policy override lets operators inject an oslo.policy YAML file into an
OpenStack service charm.  The file travels as the ``policy-override`` juju
file resource attached with ``juju attach-resource``; an attached resource
can never be detached, so an EMPTY file means "no override".  The content is
also stored in the cluster database because a resource's bytes cannot be
downloaded back through juju.

An override is validated on the unit before it is stored and attached, so
content the service rejects never reaches the cluster database or the charm.
A stored record is the desired state; the cluster database is also the only
copy of the content because resource bytes cannot be downloaded back through
juju.
"""

import datetime
import hashlib
import json
import logging
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any

import jubilant

from sunbeam.clusterd.service import ConfigItemNotFoundException
from sunbeam.core.common import read_config, update_config
from sunbeam.core.juju import (
    POLICY_OVERRIDE_FILENAME,
    POLICY_OVERRIDE_RESOURCE,
    ActionFailedException,
    ApplicationNotFoundException,
    JujuException,
    JujuHelper,
    JujuWaitException,
)
from sunbeam.core.openstack import OPENSTACK_MODEL
from sunbeam.errors import SunbeamException

if TYPE_CHECKING:
    from rich.console import Console

    from sunbeam.core.deployment import Deployment

LOG = logging.getLogger(__name__)

# Cluster database config item holding the stored overrides.  The key keeps
# its historical literal (spec decision); records no longer carry a config half.
CONFIG_FILE_OVERRIDES_KEY = "ConfigFileOverrides"

# Charm actions used to validate/apply/fetch overrides on a deployed unit.
VALIDATE_OVERRIDES_ACTION = "validate-policy-overrides"
APPLY_OVERRIDES_ACTION = "apply-policy-overrides"
GET_OVERRIDES_ACTION = "get-policy-overrides"

# Seconds to wait for a unit to settle after a resource change.  Attaching a
# resource recreates the unit pod, so the apply action waits for the charm to
# finish the config-changed the attach triggered instead of racing it.
APPLY_SETTLE_TIMEOUT = 300


class ConfigOverridesError(SunbeamException):
    """Raised for any policy override related error."""


@dataclass
class ValidationResult:
    """Parsed result of an override charm action."""

    valid: bool
    summary: str = ""
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    checks: dict[str, Any] = field(default_factory=dict)
    details: dict[str, Any] = field(default_factory=dict)
    log: str = ""


def content_sha256(policy: str | None) -> str:
    """Return a stable hex digest of the stored override content."""
    digest = hashlib.sha256()
    digest.update((policy or "").encode())
    digest.update(b"\0")
    return digest.hexdigest()


def read_overrides(client) -> dict[str, dict]:
    """Read the stored overrides, returning an empty mapping when absent."""
    try:
        data = read_config(client, CONFIG_FILE_OVERRIDES_KEY)
    except ConfigItemNotFoundException:
        return {}
    except ValueError:
        LOG.warning("Unparseable %s config item, ignoring", CONFIG_FILE_OVERRIDES_KEY)
        return {}
    if not isinstance(data, dict):
        LOG.warning("Malformed %s config item, ignoring", CONFIG_FILE_OVERRIDES_KEY)
        return {}
    overrides = data.get("overrides", {})
    if not isinstance(overrides, dict):
        LOG.warning("Malformed %s config item, ignoring", CONFIG_FILE_OVERRIDES_KEY)
        return {}
    return overrides


def write_overrides(client, overrides: dict[str, dict]) -> None:
    """Persist the overrides to the cluster database."""
    update_config(client, CONFIG_FILE_OVERRIDES_KEY, {"overrides": overrides})


def get_override(client, app: str) -> dict:
    """Return the stored record for an application, raising when absent."""
    overrides = read_overrides(client)
    if app not in overrides:
        raise ConfigOverridesError(f"no policy override stored for application {app!r}")
    return overrides[app]


def set_override(client, app: str, record: dict) -> None:
    """Store (or replace) the record for an application."""
    overrides = read_overrides(client)
    overrides[app] = record
    write_overrides(client, overrides)


def remove_override(client, app: str) -> None:
    """Delete the stored record for an application."""
    overrides = read_overrides(client)
    if app not in overrides:
        raise ConfigOverridesError(f"no policy override stored for application {app!r}")
    del overrides[app]
    write_overrides(client, overrides)


def make_record(policy: str | None) -> dict:
    """Build a new store record for an application."""
    return {
        "policy": policy,
        "sha256": content_sha256(policy),
        "added_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
    }


def _coerce_bool(value: Any) -> bool:
    if isinstance(value, str):
        return value.strip().lower() in ("true", "yes", "1")
    return bool(value)


def _parse_json_list(value: Any) -> list:
    if value is None:
        return []
    if isinstance(value, list):
        return list(value)
    try:
        parsed = json.loads(value)
    except (TypeError, ValueError):
        return [str(value)] if value else []
    return parsed if isinstance(parsed, list) else [parsed]


def _parse_json_dict(value: Any) -> dict:
    if value is None:
        return {}
    if isinstance(value, dict):
        return value
    try:
        parsed = json.loads(value)
    except (TypeError, ValueError):
        return {}
    return parsed if isinstance(parsed, dict) else {}


def parse_validation_result(results: dict) -> ValidationResult:
    """Parse the action results into a :class:`ValidationResult`."""
    return ValidationResult(
        valid=_coerce_bool(results.get("valid")),
        summary=str(results.get("summary") or ""),
        errors=_parse_json_list(results.get("errors")),
        warnings=_parse_json_list(results.get("warnings")),
        checks=_parse_json_dict(results.get("checks")),
        details=_parse_json_dict(results.get("details")),
        log=str(results.get("log") or ""),
    )


def _declared_resources(jhelper: JujuHelper, app: str, model: str) -> set[str]:
    try:
        resources = jhelper.get_application_resources(app, model)
    except (JujuException, jubilant.CLIError) as e:
        raise ConfigOverridesError(
            f"application {app!r} is not deployed in model {model!r}"
        ) from e
    except json.JSONDecodeError:
        # A charm that declares no resources makes ``juju resources`` print
        # nothing, which is not JSON: no resources, not a broken listing.
        resources = []
    if not resources:
        # ``juju resources`` answers a missing application the same way as one
        # without resources (rc 0, "No resources to display."): ask the model
        # so the caller hears "not deployed" instead of "no such resource".
        try:
            jhelper.get_application(app, model)
        except (ApplicationNotFoundException, JujuException) as e:
            raise ConfigOverridesError(
                f"application {app!r} is not deployed in model {model!r}"
            ) from e
    return {str(r.get("name", "")) for r in resources}


def _require_resource(resources: set[str], app: str) -> None:
    if POLICY_OVERRIDE_RESOURCE not in resources:
        raise ConfigOverridesError(
            f"charm deployed for application {app!r} does not declare the "
            f"{POLICY_OVERRIDE_RESOURCE!r} resource; refresh to a charm "
            "revision that supports policy overrides"
        )


def check_charm_support(
    jhelper: JujuHelper,
    app: str,
    model: str = OPENSTACK_MODEL,
) -> None:
    """Ensure the deployed charm declares the policy override resource."""
    resources = _declared_resources(jhelper, app, model)
    _require_resource(resources, app)


def attach_overrides(
    jhelper: JujuHelper,
    app: str,
    policy: str | None,
    model: str = OPENSTACK_MODEL,
) -> None:
    """Attach the override content to the application's juju resource.

    The whole override is replaced: an absent content is attached as an EMPTY
    file, which the charm reads as "no override".
    """
    resources = _declared_resources(jhelper, app, model)
    _require_resource(resources, app)
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / POLICY_OVERRIDE_FILENAME
        path.write_text(policy or "")
        try:
            jhelper.attach_resource(app, model, POLICY_OVERRIDE_RESOURCE, str(path))
        except jubilant.CLIError as e:
            raise ConfigOverridesError(
                f"could not attach the {POLICY_OVERRIDE_RESOURCE} resource to "
                f"{app!r}: {e}"
            ) from e


def _run_override_action(
    jhelper: JujuHelper,
    unit: str,
    model: str,
    action: str,
    params: dict | None = None,
) -> dict:
    """Run one override action, reporting juju's non-verdict failures clearly.

    ``JujuHelper.run_action`` converts a failed task, but a juju call that
    never produced one (action undefined, unit gone, timeout) reaches here as
    a plain ``TimeoutError``/``ValueError``: the caller can only report it.
    """
    try:
        return jhelper.run_action(unit, model, action, params or {})
    except TimeoutError as e:
        raise ConfigOverridesError(
            f"the {action} action on {unit} did not finish in time"
        ) from e
    except ValueError as e:
        raise ConfigOverridesError(f"the {action} action on {unit} failed: {e}") from e


def validate_overrides(
    jhelper: JujuHelper,
    app: str,
    content: str,
    model: str = OPENSTACK_MODEL,
) -> ValidationResult:
    """Validate one override file's raw text on the application leader unit."""
    check_charm_support(jhelper, app, model=model)
    unit = jhelper.get_leader_unit(app, model)
    try:
        results = _run_override_action(
            jhelper, unit, model, VALIDATE_OVERRIDES_ACTION, {"content": content}
        )
    except ActionFailedException as e:
        if "valid" not in e.results:
            raise
        # The charm fails the action for a payload the service rejects; the
        # results still hold the verdict, which is not a run failure.
        return parse_validation_result(e.results)
    return parse_validation_result(results)


def wait_for_settle(
    jhelper: JujuHelper, app: str, model: str = OPENSTACK_MODEL
) -> bool:
    """Wait for the application to react to a resource change.

    A resource change recreates the unit pod; the unit is only ready for
    another action once the agent is back and the charm finished the
    config-changed it triggered (active, or blocked on a bad override).

    :returns: whether the application settled before the timeout.
    """
    try:
        jhelper.wait_until_desired_status(
            model,
            [app],
            status=["active", "blocked"],
            agent_status=["idle"],
            timeout=APPLY_SETTLE_TIMEOUT,
        )
    except (JujuWaitException, TimeoutError) as e:
        LOG.debug("application %s did not settle: %s", app, e)
        return False
    return True


def apply_overrides(
    jhelper: JujuHelper,
    app: str,
    model: str = OPENSTACK_MODEL,
) -> ValidationResult:
    """Apply the attached override resource via the charm's apply action.

    Attaching a resource recreates the unit pod and restarts the workload,
    so the application is waited for before the action runs: the charm has
    then finished the config-changed the attach triggered and the action
    judges the override itself.  A failed task carrying no result holds no
    verdict and is reported as is.
    """
    check_charm_support(jhelper, app, model=model)
    if not wait_for_settle(jhelper, app, model):
        LOG.debug("applying overrides on %s before it settled", app)
    unit = jhelper.get_leader_unit(app, model)
    try:
        results = _run_override_action(jhelper, unit, model, APPLY_OVERRIDES_ACTION)
    except ActionFailedException as e:
        if "valid" in e.results:
            # A verdict from the service, not a failed run.
            return parse_validation_result(e.results)
        raise
    return parse_validation_result(results)


def get_applied_overrides(
    jhelper: JujuHelper,
    app: str,
    model: str = OPENSTACK_MODEL,
) -> list[str]:
    """Return the drop-in paths the charm reports as written on the unit."""
    check_charm_support(jhelper, app, model=model)
    unit = jhelper.get_leader_unit(app, model)
    results = _run_override_action(jhelper, unit, model, GET_OVERRIDES_ACTION)
    return _parse_json_list(results.get("applied"))


def validate_stored_overrides(
    deployment: "Deployment",
) -> list[tuple[str, list[str]]]:
    """Re-validate every stored override against the deployed services.

    Enabling or disabling a feature, or resizing the deployment, changes the
    configuration and policy the services run with, which can invalidate an
    override that validated before.  Running the validation again keeps the
    stored overrides honest instead of leaving a charm in blocked state.

    :returns: one (application, errors) entry per override that no longer
              validates; empty when every stored override is still valid.
    """
    client = deployment.get_client()
    overrides = read_overrides(client)
    jhelper = JujuHelper(deployment.juju_controller)
    failures: list[tuple[str, list[str]]] = []
    for app in sorted(overrides):
        record = overrides[app]
        content = record.get("policy")
        if not content:
            continue
        errors: list[str] = []
        try:
            result = validate_overrides(jhelper, app, content)
        except (ConfigOverridesError, JujuException) as e:
            errors.append(str(e))
        else:
            if not result.valid:
                errors.extend(
                    result.errors or [result.summary or "override no longer valid"]
                )
        if errors:
            failures.append((app, errors))
    return failures


def check_stale_overrides(
    deployment: "Deployment", console: "Console", *, fail: bool
) -> None:
    """Check every stored override against the deployed services.

    Used around a change that can invalidate overrides (enabling a feature,
    resizing the deployment): such a change alters the configuration and
    policy the services run with.

    :param fail: report the change as failed (used before the change), so it
        does not land with a charm blocked by an override that stopped
        validating.  When unset the overrides are only reported (used after
        the change, when they cannot hold it back anymore).
    :raises ConfigOverridesError: naming the applications that failed, when
        ``fail`` is set.
    """
    failures = validate_stored_overrides(deployment)
    if not failures:
        return
    if fail:
        for app, errors in failures:
            console.print(f"[red]error:[/red] {app}: {'; '.join(errors)}")
        raise ConfigOverridesError(
            "policy override validation failed for "
            + ", ".join(app for app, _ in failures)
        )
    for app, errors in failures:
        console.print(
            f"[yellow]warning:[/yellow] policy override for {app} no "
            f"longer validates: {'; '.join(errors)}\n"
            f"Inspect it with `sunbeam cluster policy show {app}` and "
            f"fix or clear it."
        )
