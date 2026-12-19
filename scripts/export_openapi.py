#!/usr/bin/env python3
"""Write the FastAPI OpenAPI schema to docs/openapi.json."""
import json
from pathlib import Path

from pkion.api import app


def main() -> int:
    out = Path(__file__).resolve().parent.parent / "docs" / "openapi.json"
    out.write_text(json.dumps(app.openapi(), indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"Wrote {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
