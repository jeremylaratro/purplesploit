"""One-command BloodHound escalation analyzer and offline HTML report writer."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from zipfile import BadZipFile

from .ad_ingest import ingest_ad
from .ad_report import render_report
from purplesploit.validation.ad_search import find_escalations


_NO_OWNED_WARNING = (
    "no --owned given: analyzing from all principals; pass --owned "
    "<SID|name> to focus (more useful)"
)


def _source_path(value: str) -> Path:
    path = Path(value)
    if not path.exists():
        raise ValueError(f"source does not exist: {path}")
    if path.is_dir() or path.is_file() and path.suffix.lower() in {".zip", ".json"}:
        return path
    raise ValueError(f"source must be a BloodHound directory, .zip, or .json file: {path}")


def _write_json(path: Path, value) -> None:
    path.write_text(json.dumps(value, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="purplesploit-cli ad-auto",
        description="Analyze BloodHound data and write an offline AD escalation report.",
    )
    parser.add_argument("sources", nargs="+", metavar="BLOODHOUND",
                        help="BloodHound collector zip, directory, or JSON file")
    parser.add_argument("--owned", metavar="SID|NAME", action="append", default=[],
                        help="principal whose credentials/access you control (repeatable)")
    parser.add_argument("--target", metavar="SID|NAME", action="append", default=[],
                        help="explicit high-value target (repeatable)")
    parser.add_argument("-o", "--out-dir", default=".", metavar="DIR",
                        help="output directory (default: current directory)")
    parser.add_argument("--json", action="store_true", help="print the result summary as JSON")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv if argv is not None else sys.argv[1:])
    try:
        sources = [_source_path(value) for value in args.sources]
        out_dir = Path(args.out_dir)
        if out_dir.exists() and not out_dir.is_dir():
            raise ValueError(f"output path is not a directory: {out_dir}")
        out_dir.mkdir(parents=True, exist_ok=True)

        if not args.owned:
            print(_NO_OWNED_WARNING, file=sys.stderr)

        bloodhound = sources[0] if len(sources) == 1 else sources
        graph, ingest_summary = ingest_ad(bloodhound=bloodhound)
        escalations = find_escalations(
            graph,
            controlled=args.owned,
            operator_targets=args.target,
            auto_start=not args.owned,
        )

        playbooks = []
        try:
            from purplesploit.validation.ad_playbook import recommend_from_escalations
        except ImportError:
            pass
        else:
            playbooks = recommend_from_escalations(escalations)

        stem = sources[0].stem or sources[0].name or "ad-auto"
        report_path = out_dir / f"{stem}-report.html"
        graph_path = out_dir / "graph.json"
        paths_path = out_dir / "paths.json"
        playbooks_path = out_dir / "playbooks.json"

        report_path.write_text(
            render_report(graph, escalations, playbooks=playbooks), encoding="utf-8"
        )
        _write_json(graph_path, graph.to_dict())
        _write_json(paths_path, escalations)
        written = [report_path, graph_path, paths_path]
        if playbooks:
            _write_json(playbooks_path, {"playbooks": playbooks})
            written.append(playbooks_path)

        summary = {
            "ingest": ingest_summary,
            "path_count": escalations.get("path_count", 0),
            "classification": escalations.get("classification"),
            "written": [str(path) for path in written],
        }
        if args.json:
            print(json.dumps(summary, indent=2, ensure_ascii=False))
        else:
            print(f"[+] escalation analysis: {summary['path_count']} path(s)")
            for path in written:
                print(f"[+] wrote {path}")
        return 0
    except (OSError, ValueError, TypeError, KeyError, BadZipFile) as exc:
        print(f"ad-auto: error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
