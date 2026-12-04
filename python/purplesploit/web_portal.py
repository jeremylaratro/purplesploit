"""Serve the supported web application through its composition factory."""
from __future__ import annotations

import argparse
import os


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(
        prog="purplesploit-web", description="PurpleSploit web portal and services API."
    )
    parser.add_argument("--host", default=os.getenv("PURPLESPLOIT_HOST", "127.0.0.1"))
    parser.add_argument("--port", type=int, default=os.getenv("PURPLESPLOIT_PORT", "8000"))
    parser.add_argument("--data-dir", help="service data directory (default PURPLESPLOIT_DATA_DIR or .data)")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--secure", action="store_true",
                      help="require PURPLESPLOIT_API_TOKEN (at least 16 characters)")
    mode.add_argument("--insecure", action="store_true",
                      help="run without authentication (default without a configured token)")
    args = parser.parse_args(argv)

    import uvicorn
    from .services.security import warn_insecure
    from .services.server import build_application

    # The web portal is INSECURE by default -- no token, no Origin/CSRF guard -- so a
    # local dashboard "just works" regardless of any PURPLESPLOIT_API_TOKEN that may be
    # lingering in the environment. Authentication is strictly opt-in via --secure
    # (which then requires a >=16 char PURPLESPLOIT_API_TOKEN). This is a deliberate
    # lab-tool default; the loud banner below makes the mode unmistakable.
    insecure = not args.secure
    if not insecure and len(os.getenv("PURPLESPLOIT_API_TOKEN", "")) < 16:
        parser.exit(2, "error: --secure requires PURPLESPLOIT_API_TOKEN (>=16 chars)\n")
    try:
        app = build_application(data_dir=args.data_dir, bind_host=args.host, insecure=insecure)
    except RuntimeError as exc:
        parser.exit(2, f"error: {exc}\n")
    if insecure:
        warn_insecure(args.host, args.port, "web portal")
    uvicorn.run(app, host=args.host, port=args.port, log_level="info")


if __name__ == "__main__":
    main()
