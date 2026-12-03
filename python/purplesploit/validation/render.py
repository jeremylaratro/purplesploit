"""Operator-facing rendering for the validation CLI.

The engine speaks proof.v1 JSON; operators want a readable summary and live progress.
This module turns a report into either (a) the exact JSON the engine produces — for
pipes, scripts, and tests — or (b) a compact human summary, and shows a live progress
spinner (on stderr) while a long run executes.

Format selection (``want_human``): ``--json`` forces JSON, ``--human`` forces the
summary, and the default (``auto``) is human when **stdout is a TTY** and JSON when it
is piped. So an operator at a terminal gets the summary, while a pipe/redirect/test gets
unchanged JSON — no existing machine consumer breaks.

Nothing here prints a secret: it renders only the already-secret-free proof.v1 fields.
"""
from __future__ import annotations

import json
import sys
from typing import Any, Callable, Optional

_OK = "[green]✓[/green]"
_BAD = "[red]✗[/red]"


def _console(*, stderr: bool = False):
    from rich.console import Console
    return Console(stderr=stderr, highlight=False, soft_wrap=False, emoji=False)


def want_human(args) -> bool:
    fmt = getattr(args, "output_format", "auto")
    if fmt == "json":
        return False
    if fmt == "human":
        return True
    return sys.stdout.isatty()


def with_progress(label: str, fn: Callable[[], Any]) -> Any:
    """Run ``fn`` while showing a spinner + elapsed time on stderr (only if stderr is a
    TTY). stdout is untouched, so ``run ... --json > file`` still shows live progress."""
    if not sys.stderr.isatty():
        return fn()
    try:
        from rich.progress import (Progress, SpinnerColumn, TextColumn, TimeElapsedColumn)
    except Exception:
        return fn()
    with Progress(SpinnerColumn(), TextColumn("[bold cyan]{task.description}"),
                  TimeElapsedColumn(), transient=True, console=_console(stderr=True)) as p:
        p.add_task(label, total=None)
        return fn()


# --------------------------------------------------------------- error humanization
# Fixed, non-secret error codes -> (what happened, how to fix). Unknown codes fall back
# to a humanized form of the code, so a new code never renders worse than the raw JSON.
ERROR_HELP: dict[str, tuple[str, str]] = {
    "no_terminal": ("No interactive terminal to read the secret.",
                    "Run in a real terminal; over SSH use -t. The secret is never read "
                    "from a pipe/redirect."),
    "invalid_identity": ("The username or domain is invalid.",
                         "Use a bare username (no \\ / @) and a DNS-style domain."),
    "invalid_value": ("The credential value is invalid.",
                      "A password must be non-empty; an NT hash is 32 hex (or LM:NT)."),
    "store_corrupt": ("The credential store file is corrupt.",
                      "Inspect or remove the store under <output>/cred-store."),
    "invalid_index": ("No stored credential at that index.",
                      "Run `creds list` to see valid indices."),
    "not_exportable": ("That credential cannot be exported.",
                       "Only retained PFX/ccache material is exportable."),
    "destination_exists": ("The export destination already exists.",
                           "Choose a new --file path (export never overwrites)."),
    "store_io": ("The credential store could not be read or written.",
                 "Check the --output / --cred-store-dir path and permissions."),
    "secret_requires_insecure": ("A secret supplied on --secret requires --insecure.",
                                 "Add --insecure to accept argv exposure (shell history / ps), "
                                 "or omit --secret to be prompted on the terminal."),
    "one_target_required": ("This command accepts exactly one --target.",
                            "Pass a single --target."),
    "unknown_goal": ("The --goal is not a known capability state.", ""),
    "unknown_technique": ("An unknown or unimplemented technique was requested.",
                          "See `run --help` / `ioc` for the valid set."),
    "unknown_parameter": ("An unknown --param was supplied for this technique.",
                          "See the technique's accepted params (discover --proposals fills them)."),
    "invalid_parameter": ("A --param value was rejected.", ""),
    "expected_technique_parameter": ("Params here must be TECHNIQUE.key=value.", ""),
    "discover_parameter_must_be_public_technique_selector":
        ("discover --param must be TECHNIQUE.key=value for a known technique.", ""),
    "service_ticket_unsupported_for_command":
        ("Service-ticket auth is not supported for this command.", ""),
    "proposal_context_changed": ("The saved proposal no longer matches this run.",
                                 "Re-run discover --proposals to regenerate it."),
    "empty_scope": ("No in-scope targets; planning halted.",
                    "Widen --scope / --scope-domain / --scope-enumerate."),
    "planning_failed": ("The autopwn planner could not build a plan.", ""),
    "planner_input_or_audit_error": ("The autopwn input or audit check failed.", ""),
    "dispatch_error": ("The command failed during execution.",
                       "Re-run with --json for the full receipt and errors."),
}


def _humanize_code(code: str) -> tuple[str, str]:
    if code in ERROR_HELP:
        return ERROR_HELP[code]
    if code.startswith("missing_dependency:"):
        tool = code.split(":", 1)[1]
        return (f"A required tool/library is missing: {tool}.",
                "Install it (Kali ships most; else scripts/install-ad-toolchain.sh).")
    base = code.split(":", 1)[0]
    if base in ERROR_HELP:
        return ERROR_HELP[base]
    return (code.replace("_", " ").capitalize() + ".", "")


# ------------------------------------------------------------------- renderers
def _emit_json(payload, *, indent: Optional[int] = None) -> None:
    json.dump(payload, sys.stdout, indent=indent, default=str)
    sys.stdout.write("\n")


def emit_error(payload: dict, args) -> None:
    if not want_human(args):
        _emit_json(payload)                         # no-indent, matches the original dumps
        return
    try:
        c = _console()
        errors = payload.get("errors") or []
        reason = payload.get("reason")
        codes = [reason] if reason else list(errors)
        if not codes:
            codes = ["error"]
        for code in codes:
            msg, fix = _humanize_code(str(code))
            c.print(f"[bold red]✗ {msg}[/bold red]  [dim]({code})[/dim]")
            if fix:
                c.print(f"  [dim]→ {fix}[/dim]")
    except Exception:                               # rendering must never lose the error
        _emit_json(payload)


def _verdict(receipt: dict) -> str:
    if receipt.get("complete") is True:
        return "[bold green]PASS[/bold green]"
    if receipt.get("terminal_fact") is None and not receipt.get("steps"):
        return "[bold yellow]INCONCLUSIVE[/bold yellow]"
    return "[bold red]NOT PROVEN[/bold red]"


def _render_run(receipt: dict, receipt_path: Optional[str]) -> None:
    c = _console()
    tech = receipt.get("technique") or "technique"
    c.print(f"\n[bold]{tech}[/bold]  {_verdict(receipt)}")
    tf = receipt.get("terminal_fact")
    if isinstance(tf, dict):
        pred = tf.get("predicate") or tf.get("summary") or tf.get("kind")
        mark = _OK if tf.get("ok") else _BAD
        if pred:
            imp = f"  [dim](as {tf['impersonated']})[/dim]" if tf.get("impersonated") else ""
            c.print(f"  {mark} {pred}{imp}")
    steps = receipt.get("steps") or []
    if steps:
        c.print("  [dim]steps:[/dim]")
        for s in steps:
            mark = _OK if s.get("ok") else _BAD
            note = f"  [dim]{s.get('note')}[/dim]" if s.get("note") else ""
            c.print(f"    {mark} {s.get('name','')}{note}")
    mut = receipt.get("mutation") or {}
    if mut.get("applied"):
        rb = (mut.get("rollback") or {})
        rbmark = _OK if rb.get("performed") and rb.get("verified") else _BAD
        c.print(f"  [dim]mutation applied; rollback[/dim] {rbmark}")
    for e in receipt.get("errors") or []:
        msg, _ = _humanize_code(str(e))
        c.print(f"  [red]! {msg}[/red] [dim]({e})[/dim]")
    score = receipt.get("score") or {}
    if isinstance(score, dict) and score.get("scored"):
        c.print(f"  [dim]score:[/dim] {score.get('score')}")
    if receipt_path:
        c.print(f"  [dim]receipt: {receipt_path}[/dim]")


def _render_discover(report: dict) -> None:
    from rich.table import Table
    c = _console()
    exploited = report.get("exploited") or []
    c.print("\n[bold]Discovery[/bold] "
            + ("[green](auto-exploited)[/green]" if exploited else "[dim](read-only)[/dim]"))
    summary = report.get("summary") or {}
    if summary:
        parts = [f"viable {summary.get('viable', 0)}",
                 f"eligible {summary.get('eligible_for_autoexploit', 0)}"]
        if summary.get("unknown") is not None:
            parts.append(f"unknown {summary['unknown']}")
        if summary.get("total") is not None:
            parts.append(f"total {summary['total']}")
        c.print("  " + " · ".join(parts))
    rows = report.get("discovery") or []
    if isinstance(rows, list) and rows:
        t = Table(show_header=True, header_style="bold", box=None, pad_edge=False)
        t.add_column("technique"); t.add_column("viable"); t.add_column("why")
        # viable first, then unknown, then not-viable — most actionable on top
        order = {True: 0, None: 1, False: 2}
        def _key(r):
            return order.get(None if r.get("unknown") else bool(r.get("viable")), 3)
        for r in sorted((x for x in rows if isinstance(x, dict)), key=_key):
            if r.get("unknown"):
                mark = "[yellow]?[/yellow]"
            elif r.get("viable"):
                mark = _OK
            else:
                mark = "[dim]✗[/dim]"
            t.add_row(str(r.get("technique", "?")), mark, str(r.get("reason") or ""))
        c.print(t)
    for e in exploited:
        mark = _OK if e.get("complete") else _BAD
        c.print(f"  {mark} exploited {e.get('technique')}")
    props = report.get("proposals")
    if props:
        c.print(f"  [dim]{len(props)} proposal(s) — copy a command below to run a reviewed technique "
                "(full receipts in --json)[/dim]")
        for proposal in props:
            c.print(f"  {proposal.get('technique', '?')} on {proposal.get('host', '?')} "
                    f"[id {proposal.get('id', '?')}]", markup=False, highlight=False,
                    emoji=False)
            # Commands are already secret-safe. Preserve shell quoting and avoid
            # Rich markup, highlighting, or inserted line breaks when copying.
            c.print("    " + proposal.get("command", ""), markup=False,
                    highlight=False, emoji=False, soft_wrap=True)


def _render_ioc(report: dict) -> None:
    from rich.table import Table
    c = _console()
    gate = report.get("gate", "?")
    gcol = "green" if gate == "open" else "yellow"
    c.print(f"\n[bold]IOC25 readiness[/bold] — gate [{gcol}]{gate}[/{gcol}]")
    c.print(f"  selected {report.get('selected')} · registered {report.get('registered')} "
            f"· recipe-verified {report.get('recipe_verified')} · certified {report.get('ioc_certified')}")
    if report.get("gate_reason"):
        c.print(f"  [dim]{report['gate_reason']}[/dim]")
    techs = report.get("techniques") or []
    if techs:
        t = Table(show_header=True, header_style="bold", box=None, pad_edge=False)
        for col in ("technique", "family", "reg", "verified", "certified", "variants"):
            t.add_column(col)
        for row in techs:
            t.add_row(
                row.get("technique", "?"), row.get("family", ""),
                _OK if row.get("registered") else _BAD,
                _OK if row.get("recipe_verified") else _BAD,
                _OK if row.get("ioc_certified") else _BAD,
                ", ".join(row.get("required_variants") or []))
        c.print(t)


def _render_autopwn(report: dict) -> None:
    c = _console()
    status = report.get("status", "?")
    reached = report.get("goal_reached")
    col = "green" if reached else "yellow"
    goal = f" · goal [cyan]{report['goal_status']}[/cyan]" if report.get("goal_status") else ""
    c.print(f"\n[bold]autopwn[/bold] — status [{col}]{status}[/{col}]{goal}")
    path = report.get("executed_path") or report.get("projected_path") or []
    if isinstance(path, list) and path:
        verb = "executed" if report.get("executed_path") else "projected"
        c.print(f"  [dim]{verb} path:[/dim]")
        for i, hop in enumerate(path, 1):
            if not isinstance(hop, dict):
                continue
            tgt = hop.get("target")
            tgt = f" → {tgt}" if tgt else ""
            goal_mark = " [green](reaches goal)[/green]" if hop.get("would_reach_goal") else ""
            c.print(f"    {i}. {hop.get('technique', '?')}{tgt}{goal_mark}")
    for e in report.get("errors") or []:
        msg, _ = _humanize_code(str(e))
        c.print(f"  [red]! {msg}[/red]")


def _render_pipeline(report: dict) -> None:
    c = _console()
    executed = report.get("executed") or []
    proven = sum(1 for e in executed if isinstance(e, dict) and e.get("complete"))
    c.print(f"\n[bold]pipeline[/bold] — {report.get('findings_total', 0)} finding(s), "
            f"{len(executed)} validated, [green]{proven} proven[/green]")
    for e in executed:
        if isinstance(e, dict):
            mark = _OK if e.get("complete") else _BAD
            c.print(f"  {mark} {e.get('technique', '?')}")
    skipped = report.get("skipped") or []
    if skipped:
        c.print(f"  [dim]{len(skipped)} skipped by probe[/dim]")
    score = report.get("score") or {}
    if isinstance(score, dict) and score.get("scored"):
        c.print(f"  [dim]score:[/dim] {score.get('result', score)}")


def _render_chain(report: dict) -> None:
    c = _console()
    reached = report.get("reached")
    col = "green" if reached else "yellow"
    clean = (" [green](clean)[/green]" if report.get("clean")
             else " [yellow](not fully torn down)[/yellow]")
    c.print(f"\n[bold]chain[/bold] → {report.get('goal', '?')} "
            f"[{col}]{'reached' if reached else 'not reached'}[/{col}]{clean}")
    if report.get("note"):
        c.print(f"  [dim]{report['note']}[/dim]")
    path = report.get("path") or []
    if path:
        c.print("  path: " + " → ".join(str(p) for p in path))
    if report.get("escalation"):
        c.print(f"  [dim]escalation:[/dim] {report['escalation']}")


def _render_inventory(report: dict) -> None:
    c = _console()
    status = report.get("status", "?")
    col = "green" if status == "complete" else "yellow"
    parts = (report.get("schema") or "inventory").split(".")
    label = parts[-2] if len(parts) >= 2 else "inventory"
    c.print(f"\n[bold]{label}[/bold] — [{col}]{status}[/{col}]")
    if report.get("reason"):
        msg, _ = _humanize_code(str(report["reason"]))
        c.print(f"  [dim]{msg}[/dim]")
    cas = report.get("certificate_authorities") or []
    tmpls = report.get("certificate_templates") or []
    if cas or tmpls or report.get("ca_count") is not None:
        c.print(f"  CAs {report.get('ca_count', len(cas))} · "
                f"templates {report.get('template_count', len(tmpls))} · "
                f"vulnerable {report.get('vulnerable_template_count', 0)}")
    for t in [x for x in tmpls if isinstance(x, dict) and x.get("esc")][:50]:
        escs = ", ".join(str(e) for e in (t.get("esc") or []))
        name = t.get("name") or t.get("cn") or t.get("template") or "?"
        c.print(f"    [red]• {name}[/red] [dim]({escs})[/dim]")
    # Fallback item list for the other inventory schemas (ca-info / pki).
    other = report.get("items") or report.get("objects") or []
    for it in other[:50] if isinstance(other, list) else []:
        if isinstance(it, dict):
            c.print(f"    • {it.get('name') or it.get('cn') or str(it)[:60]}")


def _render_creds(report) -> None:
    from rich.table import Table
    c = _console()
    if isinstance(report, dict):
        if report.get("added"):
            c.print(f"[green]✓ added[/green] {report.get('secret_type')} for "
                    f"{report.get('principal')}@{report.get('domain')}")
            return
        if report.get("cleared"):
            c.print("[green]✓ credential store cleared[/green]")
            return
        if "path" in report or "exported" in report:
            c.print(f"[green]✓ exported[/green] [dim]{report.get('path', report)}[/dim]")
            return
        creds = report.get("credentials") or []
    else:
        creds = report or []
    if not creds:
        c.print("[dim]no stored credentials[/dim]")
        return
    t = Table(show_header=True, header_style="bold", box=None, pad_edge=False)
    for col in ("#", "principal", "domain", "type", "source"):
        t.add_column(col)
    for i, entry in enumerate(creds):
        t.add_row(str(i), entry.get("principal", ""), entry.get("domain", ""),
                  entry.get("secret_type", ""), entry.get("source_technique", ""))
    c.print(t)


def _render_generic(report: Any) -> None:
    c = _console()
    from rich.syntax import Syntax
    text = json.dumps(report, indent=2, default=str)
    if len(text) <= 1200:
        c.print(Syntax(text, "json", background_color="default", word_wrap=True))
    else:
        c.print(f"[dim]{text[:1200]}…[/dim]")
        c.print("[dim](truncated — use --json for the full receipt)[/dim]")


def _emit_human(report, command, receipt_path, args) -> None:
    if command == "creds":                      # creds list returns a list, not a dict
        _render_creds(report)
        return
    if not isinstance(report, dict):
        _render_generic(report)
        return
    if report.get("errors") and not report.get("steps") and report.get("terminal_fact") is None \
            and "complete" not in report:
        emit_error(report, args)
        return
    schema = str(report.get("schema") or "")
    if command == "ioc" or "ioc25" in schema:
        _render_ioc(report)
    elif command in ("adcs-inventory", "adcs-pki-inventory", "adcs-ca-info") or "inventory" in schema or "ca-info" in schema:
        _render_inventory(report)
    elif command == "autopwn" or ("status" in report and ("hops" in report or "plan" in report)):
        _render_autopwn(report)
    elif command == "discover":
        _render_discover(report)
    elif command == "chain" or "chain.v1" in schema:
        _render_chain(report)
    elif command == "pipeline" or ("findings_total" in report and "executed" in report):
        _render_pipeline(report)
    elif command == "run" or "complete" in report:
        _render_run(report, receipt_path)
    else:
        _render_generic(report)


def emit(report: dict, args, *, command: Optional[str] = None,
         receipt_path: Optional[str] = None) -> None:
    """Print ``report`` as JSON (machine) or a human summary (TTY/--human).

    EVERY human path is under one fallback: if rendering raises for ANY reason
    (a bad shape, a rich import/console failure), the exact JSON is written
    instead, so a result is never lost."""
    if not want_human(args):
        _emit_json(report, indent=2)
        return
    try:
        _emit_human(report, command, receipt_path, args)
    except Exception:
        _emit_json(report, indent=2)
