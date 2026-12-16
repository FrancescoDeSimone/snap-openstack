# SPDX-FileCopyrightText: 2026 - Canonical Ltd
# SPDX-License-Identifier: Apache-2.0
"""``sunbeam cluster policy`` — manage per-service oslo.policy overrides."""

import functools
import logging
from pathlib import Path

import click
from rich.console import Console
from rich.table import Column, Table

from sunbeam.core.checks import JujuLoginCheck, run_preflight_checks
from sunbeam.core.common import CONTEXT_SETTINGS
from sunbeam.core.deployment import Deployment
from sunbeam.core.juju import JujuException, JujuHelper
from sunbeam.core.policy_advisories import print_advisories
from sunbeam.core.policy_overrides import (
    ConfigOverridesError,
    ValidationResult,
    apply_overrides,
    attach_overrides,
    check_charm_support,
    get_applied_overrides,
    get_override,
    make_record,
    read_overrides,
    remove_override,
    set_override,
    validate_overrides,
)
from sunbeam.core.service_names import display_name, resolve_service
from sunbeam.utils import CatchGroup, click_option_show_hints

LOG = logging.getLogger(__name__)
console = Console()


def _handle_errors(func):
    """Turn policy-override/juju errors into clean click errors."""

    @functools.wraps(func)
    def wrapper(*args, **kwargs):
        try:
            return func(*args, **kwargs)
        except (ConfigOverridesError, JujuException) as e:
            raise click.ClickException(str(e)) from e

    return wrapper


def _jhelper(deployment: Deployment) -> JujuHelper:
    return JujuHelper(deployment.juju_controller)


def _preflight_checks(deployment: Deployment) -> None:
    run_preflight_checks([JujuLoginCheck(deployment.juju_account)], console)


def _read_policy_file(file: Path) -> str:
    """Read the policy file, leaving its content unchecked.

    The unit validates the content before anything is attached, so a file
    that is not a usable override is reported by the service itself.
    """
    try:
        return file.read_text()
    except OSError as e:
        raise click.ClickException(f"unable to read policy file {file}: {e}") from e


def _print_validation(result: ValidationResult) -> None:
    if result.summary:
        console.print(result.summary)
    for error in result.errors:
        console.print(f"[red]error:[/red] {error}")
    for warning in result.warnings:
        console.print(f"[yellow]warning:[/yellow] {warning}")
    for name, check in result.checks.items():
        console.print(f"check {name}: {check}")
    if result.valid:
        console.print("[green]Validation succeeded.[/green]")


def _validate_unit(jhelper: JujuHelper, app: str, policy_text: str) -> bool:
    """Validate the policy content on the leader unit."""
    result = validate_overrides(jhelper, app, policy_text)
    _print_validation(result)
    return result.valid


def _apply_attached(jhelper: JujuHelper, app: str) -> None:
    """Apply an attached override and fail when the service rejects it."""
    result = apply_overrides(jhelper, app)
    _print_validation(result)
    if not result.valid:
        raise ConfigOverridesError(f"Applying policy override for {app} failed.")
    console.print(f"Applied policy override for {display_name(app)}.")


def _clear_attached(jhelper: JujuHelper, app: str) -> None:
    """Clear the attached override resource and let the charm drop it."""
    attach_overrides(jhelper, app, None)
    result = apply_overrides(jhelper, app)
    if not result.valid:
        _print_validation(result)
        raise ConfigOverridesError(f"Clearing policy override for {app} failed.")


@click.group("policy", context_settings=CONTEXT_SETTINGS, cls=CatchGroup)
@click.pass_context
def policy(ctx: click.Context) -> None:
    """Manage per-service policy overrides."""


@policy.command("set")
@click.argument("service", type=str)
@click.argument("file", type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click_option_show_hints
@click.pass_context
@_handle_errors
def set_policy(ctx: click.Context, service: str, file: Path, show_hints: bool) -> None:
    """Store a policy override for a service and apply it.

    The execution order is validate -> store -> attach -> apply.  The content
    is validated on the deployed service first: content the service rejects
    is not stored or attached, and any existing override stays untouched.  A
    stored record is the desired state; if applying it fails the command
    reports the error and the override can be cleared or replaced.
    """
    deployment: Deployment = ctx.obj
    client = deployment.get_client()
    app = resolve_service(service)
    policy_text = _read_policy_file(file)

    _preflight_checks(deployment)
    jhelper = _jhelper(deployment)
    check_charm_support(jhelper, app)

    if not _validate_unit(jhelper, app, policy_text):
        raise ConfigOverridesError(
            f"Validation failed for {app}; override not stored."
        )

    print_advisories(console, app)
    record = make_record(policy_text)
    set_override(client, app, record)
    console.print(
        f"Stored policy override for {display_name(app)} "
        f"(sha256 {record['sha256'][:12]})."
    )

    attach_overrides(jhelper, app, policy_text)
    _apply_attached(jhelper, app)


@policy.command("show")
@click.argument("service", type=str)
@click.option(
    "--output",
    type=click.Path(dir_okay=False, path_type=Path),
    default=None,
    help="Write the stored policy to this path instead of printing it.",
)
@click_option_show_hints
@click.pass_context
@_handle_errors
def show_policy(
    ctx: click.Context, service: str, output: Path | None, show_hints: bool
) -> None:
    """Show the stored policy override of a service.

    Reads the stored override from clusterd, prints the policy content and
    queries the live application state with get-policy-overrides.  Policy
    impact advisories for the service are printed too.
    """
    deployment: Deployment = ctx.obj
    client = deployment.get_client()
    app = resolve_service(service)
    record = get_override(client, app)
    policy_text = record.get("policy")

    if output is None:
        console.print(
            f"# {display_name(app)} "
            f"(sha256 {str(record.get('sha256', ''))[:12]})"
        )
        console.print(policy_text or "", markup=False, highlight=False)

    print_advisories(console, app)

    if output is not None:
        _write_policy(output, policy_text or "")
        return

    try:
        applied = get_applied_overrides(_jhelper(deployment), app)
    except (ConfigOverridesError, JujuException) as e:
        LOG.debug("Could not fetch applied override for %s: %r", app, e)
        console.print(
            f"[yellow]warning:[/yellow] could not query the applied policy "
            f"override for {display_name(app)}: {e}"
        )
        return
    console.print(f"Applied on the unit: {', '.join(applied) or 'none'}")


@policy.command("clear")
@click.argument("service", type=str)
@click_option_show_hints
@click.pass_context
@_handle_errors
def clear_policy(ctx: click.Context, service: str, show_hints: bool) -> None:
    """Clear a policy override from a service.

    Attaches an empty placeholder resource to remove the drop-in file from
    the workload, then deletes the stored record.  No confirmation prompt is
    required.
    """
    deployment: Deployment = ctx.obj
    client = deployment.get_client()
    app = resolve_service(service)
    get_override(client, app)

    _preflight_checks(deployment)
    jhelper = _jhelper(deployment)
    check_charm_support(jhelper, app)
    _clear_attached(jhelper, app)
    remove_override(client, app)
    console.print(f"Cleared policy override for {display_name(app)}.")


def _write_policy(output: Path, policy: str) -> None:
    """Write the stored policy to ``output``."""
    try:
        output.write_text(policy)
    except OSError as e:
        raise click.ClickException(f"unable to write {output}: {e}") from e
    console.print(f"Wrote policy to {output}")


@policy.command("list")
@click.pass_context
@_handle_errors
def list_policies(ctx: click.Context) -> None:
    """List stored policy overrides."""
    deployment: Deployment = ctx.obj
    client = deployment.get_client()
    overrides = read_overrides(client)
    if not overrides:
        console.print("No policy overrides stored.")
        return
    table = Table(
        Column("Service"),
        Column("Application"),
        Column("sha256"),
        Column("Added at"),
        title="Policy overrides",
    )
    for app in sorted(overrides):
        record = overrides[app]
        table.add_row(
            display_name(app),
            app,
            str(record.get("sha256", ""))[:12],
            str(record.get("added_at", "")),
        )
    console.print(table)
