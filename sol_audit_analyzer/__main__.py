"""Allow running as `python -m sol_audit_analyzer`."""

from .cli import main
import sys

sys.exit(main())
