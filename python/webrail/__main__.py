"""python -m webrail discover <domain> | run <domain> <action> [name=value ...] | read <url>    prints the answer as JSON."""

from __future__ import annotations

import json
import sys

from .client import Webrail, WebrailError


def main(argv: list[str]) -> int:
    kind, rest = (argv[0], argv[1:]) if argv else ("", [])
    try:
        with Webrail() as web:
            if kind == "discover" and len(rest) == 1:
                answer = web.discover(rest[0])
            elif kind == "read" and len(rest) == 1:
                answer = web.read(rest[0])
            elif kind == "run" and len(rest) >= 2 and all("=" in part for part in rest[2:]):
                answer = web.run(rest[0], rest[1], dict(part.split("=", 1) for part in rest[2:]))
            else:
                print(__doc__, file=sys.stderr)
                return 2
    except WebrailError as error:
        print(error, file=sys.stderr)
        return 1
    print(json.dumps(answer, indent=2, ensure_ascii=False))
    return 0 if answer.get("ok", True) else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
