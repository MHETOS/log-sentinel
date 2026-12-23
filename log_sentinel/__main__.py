"""Allow ``python -m log_sentinel ...``."""

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
