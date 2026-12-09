"""
PurpleSploit Main Entry Point

Offensive security framework with persistent context and improved usability.
"""

import sys
import argparse
import os

from .core.database import canonical_database_path
from .core.framework import Framework
from .ui.console import Console
from . import __version__


def _database_path(override=None) -> str:
    """Resolve the TUI database through the same default as web and CLI."""
    return str(override or os.getenv('PURPLESPLOIT_DB') or canonical_database_path())


def main():
    """Main entry point for PurpleSploit."""
    # Parse arguments
    parser = argparse.ArgumentParser(
        description="PurpleSploit - Offensive Security Framework",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  purplesploit-tui                       Start interactive console
  purplesploit-cli validate --help       Validation, discovery, and autopwn commands
  purplesploit-tui --modules ./modules   Use custom modules directory
  purplesploit-tui --db ./custom.db      Use custom database file

For more information, visit: https://github.com/jeremylaratro/purplesploit
"""
    )

    parser.add_argument(
        '--modules',
        type=str,
        help='Path to modules directory',
        default=None
    )

    parser.add_argument(
        '--db',
        type=str,
        help='Path to database file',
        default=None
    )

    parser.add_argument(
        '--version',
        action='version',
        version=f'PurpleSploit {__version__}'
    )

    args = parser.parse_args()

    try:
        db_path = _database_path(args.db)

        framework = Framework(
            modules_path=args.modules,
            db_path=db_path
        )

        # Discover modules
        framework.discover_modules()

        # Start console
        console = Console(framework)
        console.start()

    except KeyboardInterrupt:
        print("\n\nInterrupted by user")
        sys.exit(0)

    except Exception as e:
        print(f"Fatal error: {e}")
        import traceback
        traceback.print_exc()
        sys.exit(1)


if __name__ == "__main__":
    main()
