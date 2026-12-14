"""Command-line interface: analyze, evaluate, validate."""

from __future__ import annotations

import argparse
import json
import sys

from .dataset import load_csv, validate_rows
from .detector import THRESHOLD_PHISHING, analyze
from .metrics import binary_metrics, threshold_sweep


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="inovaphish",
        description="Explainable Indonesian-language phishing detection toolkit.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_analyze = sub.add_parser("analyze", help="Analyze one message")
    p_analyze.add_argument("text", help="Message text to analyze")

    p_eval = sub.add_parser("evaluate", help="Evaluate the detector on a CSV dataset")
    p_eval.add_argument("csv", help="CSV with text,label,channel,source_type")
    p_eval.add_argument("--threshold", type=float, default=THRESHOLD_PHISHING)
    p_eval.add_argument("--sweep", action="store_true", help="Also sweep thresholds 0-100")

    p_validate = sub.add_parser("validate", help="Validate a CSV dataset before sharing")
    p_validate.add_argument("csv", help="CSV with text,label,channel,source_type")

    args = parser.parse_args(argv)

    if args.command == "analyze":
        print(json.dumps(analyze(args.text).to_dict(), ensure_ascii=False, indent=2))
        return 0

    rows = load_csv(args.csv)

    if args.command == "validate":
        report = validate_rows(rows)
        print(json.dumps(report, ensure_ascii=False, indent=2))
        return 1 if report["errors"] else 0

    if args.command == "evaluate":
        report = validate_rows(rows)
        if report["errors"]:
            print(json.dumps(report, ensure_ascii=False, indent=2), file=sys.stderr)
            return 1
        scores = [analyze(row.text).score for row in rows]
        y_true = [row.y for row in rows]
        y_pred = [1 if score >= args.threshold else 0 for score in scores]
        output = {
            "threshold": args.threshold,
            "metrics": binary_metrics(y_true, y_pred).to_dict(),
        }
        if args.sweep:
            output["threshold_sweep"] = threshold_sweep(y_true, scores)
        print(json.dumps(output, ensure_ascii=False, indent=2))
        return 0

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
