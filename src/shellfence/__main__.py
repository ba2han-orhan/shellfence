"""Allow running shellfence via ``python3 -m shellfence``."""

from .cli import main

raise SystemExit(main())
