"""Command line: python -m phishguard <url> [<url> ...] [--json]"""
import argparse
import json
import sys

from .analyzer import analyze


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="phishguard", description="Check URLs for common phishing signs."
    )
    parser.add_argument("urls", nargs="+", help="one or more URLs to analyze")
    parser.add_argument("--json", action="store_true", help="print JSON")
    args = parser.parse_args(argv)

    results, exit_code = [], 0
    for url in args.urls:
        try:
            results.append(analyze(url))
        except ValueError as err:
            print(f"error: {url!r}: {err}", file=sys.stderr)
            exit_code = 2

    if args.json:
        print(json.dumps([r.to_dict() for r in results], indent=2))
    else:
        for r in results:
            print(f"{r.url}\n  {r.verdict} (score {r.score}/100)")
            for f in r.findings:
                print(f"  +{f.points}  {f.reason}")
            if not r.findings:
                print("  No common phishing indicators found (not a guarantee it is safe).")
            print()

    if exit_code == 0 and any(r.verdict == "High risk" for r in results):
        exit_code = 1
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
