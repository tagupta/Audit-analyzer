"""Command-line interface for Sol Audit Analyzer."""

import argparse
import sys
from pathlib import Path

from . import __version__
from .discovery import find_all_protocols
from .pipeline import analyze_protocol


BANNER = r"""
  ╔═══════════════════════════════════════════════════════╗
  ║         Sol Audit Analyzer v{version:<22s}║
  ║  Automated Solidity Security Audit Report Generator   ║
  ╚═══════════════════════════════════════════════════════╝
"""


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="sol-audit-analyzer",
        description="Automated Solidity protocol security analysis report generator.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  %(prog)s path/to/protocol                   # Analyze a single protocol
  %(prog)s --all                               # Discover & analyze all protocols
  %(prog)s path/to/protocol --format json      # Output as JSON
  %(prog)s --all --force                       # Overwrite existing reports
        """,
    )
    parser.add_argument(
        "target",
        nargs="?",
        default=None,
        help="Path to a protocol folder to analyze",
    )
    parser.add_argument(
        "--all", "-a",
        action="store_true",
        help="Discover and analyze all protocol folders in the workspace",
    )
    parser.add_argument(
        "--force", "-f",
        action="store_true",
        help="Overwrite existing analysis files",
    )
    parser.add_argument(
        "--format",
        choices=["markdown", "json"],
        default="markdown",
        help="Output format (default: markdown)",
    )
    parser.add_argument(
        "--workspace", "-w",
        type=str,
        default=None,
        help="Workspace root for --all discovery (default: current directory)",
    )
    parser.add_argument(
        "--version", "-v",
        action="version",
        version=f"%(prog)s {__version__}",
    )

    args = parser.parse_args(argv)

    print(BANNER.format(version=__version__))

    workspace = Path(args.workspace).resolve() if args.workspace else Path.cwd()

    if args.all:
        return _run_all(workspace, args)
    elif args.target:
        target = Path(args.target).resolve()
        if not target.is_dir():
            print(f"Error: {target} is not a directory")
            return 1
        result = analyze_protocol(target, force=args.force, output_format=args.format)
        print("\nDone." if result else "\nNo findings to analyze.")
        return 0 if result else 1
    else:
        parser.print_help()
        return 1


def _run_all(workspace: Path, args) -> int:
    protocols = find_all_protocols(workspace)
    if not protocols:
        print("No protocol folders with findings discovered.")
        return 1

    print(f"Discovered {len(protocols)} protocol folder(s):\n")
    for p in protocols:
        try:
            print(f"  -> {p.relative_to(workspace)}")
        except ValueError:
            print(f"  -> {p}")
    print()

    results = []
    for p in protocols:
        result = analyze_protocol(p, force=args.force, output_format=args.format)
        results.append(result)
        print()

    success = sum(1 for r in results if r is not None)
    print(f"Done. {success}/{len(protocols)} protocols analyzed successfully.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
