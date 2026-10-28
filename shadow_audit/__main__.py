"""Enable `python -m shadow_audit <command>` and PyInstaller entrypoint."""
import sys

try:
    from shadow_audit.cli import main
except ImportError:
    from .cli import main

if __name__ == "__main__":
    sys.exit(main())
