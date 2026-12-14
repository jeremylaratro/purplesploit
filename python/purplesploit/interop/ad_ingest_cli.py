"""`purplesploit-cli ad-ingest` — merge AD sources into one canonical graph (S1).

Ingests any subset of BloodHound (CE/legacy zip or dir), ldapdomaindump (dir/file),
bloodyAD (--json or --bh zip), and an aranum run directory into one de-duplicated,
secret-redacted AD graph, and writes the graph JSON for the analysis/visualization
layers. Read-only; contacts no target; never emits a secret value.
"""
from __future__ import annotations

import argparse
import json
import sys

from .ad_ingest import ingest_ad
from .ad_redaction import redact


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="purplesploit-cli ad-ingest",
        description="Merge BloodHound, ldapdomaindump, bloodyAD, and aranum outputs into "
                    "one canonical, secret-redacted Active Directory attack graph.")
    parser.add_argument("--bloodhound", metavar="ZIP|DIR", help="BloodHound CE/legacy collector output")
    parser.add_argument("--ldapdomaindump", metavar="DIR|FILE", help="ldapdomaindump domain_*.json")
    parser.add_argument("--bloodyad", metavar="JSON|ZIP", help="bloodyAD --json objects or --bh zip")
    parser.add_argument("--aranum", metavar="RUN_DIR", help="aranum run directory (network-enum overlay)")
    parser.add_argument("-o", "--output", metavar="GRAPH.json", help="write the merged graph JSON here")
    parser.add_argument("--controlled", metavar="SID|NAME", action="append", default=[],
                        help="a principal we own/hold creds for (repeatable) -> run escalation analysis")
    parser.add_argument("--target", metavar="SID|NAME", action="append", default=[],
                        help="an explicit high-value target for escalation analysis (repeatable)")
    parser.add_argument("--escalations", metavar="PATHS.json", help="write ranked escalation paths JSON here")
    parser.add_argument("--playbooks", metavar="PLAYBOOKS.json", help="write recommended playbooks JSON here")
    parser.add_argument("--json", action="store_true", help="print the summary as JSON")
    args = parser.parse_args(argv if argv is not None else sys.argv[1:])

    if not any((args.bloodhound, args.ldapdomaindump, args.bloodyad, args.aranum)):
        parser.error("supply at least one source (--bloodhound/--ldapdomaindump/--bloodyad/--aranum)")

    graph, summary = ingest_ad(
        bloodhound=args.bloodhound, ldapdomaindump=args.ldapdomaindump,
        bloodyad=args.bloodyad, aranum=args.aranum)

    # Run the escalation analysis FIRST -- it classifies the graph in place (controlled /
    # high_value / operator_target), so the graph written for the attack-path page carries
    # those flags and the page can colour owned/target nodes (Claude audit defect 21).
    escalations = None
    if args.controlled or args.target:
        from purplesploit.validation.ad_search import find_escalations
        escalations = find_escalations(graph, controlled=args.controlled, operator_targets=args.target)

    if args.output:
        # Final redaction net over the whole serialization — covers the BloodHound
        # importer's retained Properties/unsupported records too (design F9).
        safe = redact(graph.to_dict())
        with open(args.output, "w", encoding="utf-8") as fh:
            json.dump(safe, fh, indent=2)

    if escalations is not None:
        if args.escalations:
            with open(args.escalations, "w", encoding="utf-8") as fh:
                json.dump(escalations, fh, indent=2)
        if args.playbooks:
            from purplesploit.validation.ad_playbook import recommend_from_escalations
            with open(args.playbooks, "w", encoding="utf-8") as fh:
                json.dump({"playbooks": recommend_from_escalations(escalations)}, fh, indent=2)

    if args.json:
        print(json.dumps({"ingest": summary, "escalations": escalations}, indent=2))
    else:
        t = summary.get("totals", {})
        print(f"[+] AD graph: {t.get('nodes', 0)} nodes, {t.get('edges', 0)} edges")
        for src in ("bloodhound", "ldapdomaindump", "bloodyad", "aranum"):
            if src in summary:
                print(f"    {src}: {summary[src]}")
        if args.output:
            print(f"[+] graph written to {args.output}")
        if escalations is not None:
            c = escalations["classification"]
            print(f"[+] escalation analysis: {c} -> {escalations['path_count']} path(s)")
            for p in escalations["paths"][:10]:
                auto = "AUTO" if p["fully_automatable"] else "manual"
                print(f"    [{auto}] {p['start']} -> {p['target']} "
                      f"(cost {p['cost']}, {p['hops']} hop(s), {p['terminal_effect']})")
            if args.escalations:
                print(f"[+] escalation paths written to {args.escalations}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
