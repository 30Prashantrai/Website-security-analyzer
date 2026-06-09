from __future__ import annotations

import sys
import urllib.request


def main() -> int:
    url = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8501/_stcore/health"
    try:
        with urllib.request.urlopen(url, timeout=5) as response:
            if response.status == 200:
                print("healthy")
                return 0
            print(f"unhealthy: HTTP {response.status}")
            return 1
    except Exception as exc:
        print(f"unhealthy: {exc}")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

