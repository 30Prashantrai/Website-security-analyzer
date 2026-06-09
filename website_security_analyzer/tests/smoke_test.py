from __future__ import annotations

import http.server
import socketserver
import sys
import threading
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

from modules.analyzer import run_passive_analysis  # noqa: E402
from modules.report_generator import generate_csv_report, generate_json_report, generate_pdf_report  # noqa: E402


HTML = """
<html>
  <head>
    <title>Smoke Test</title>
    <meta name="description" content="Local smoke test">
    <link rel="canonical" href="/">
  </head>
  <body>
    <!-- TODO internal debug marker -->
    <script>
      console.log("debug");
      const api_key = "1234567890abcdef1234567890abcdef";
    </script>
    <form method="post" action="/login">
      <input type="password" name="password">
    </form>
  </body>
</html>
"""


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Server", "SmokeServer/1.2.3")
        self.end_headers()
        self.wfile.write(HTML.encode("utf-8"))

    def log_message(self, *_args: object) -> None:
        return


def main() -> None:
    with socketserver.TCPServer(("127.0.0.1", 0), Handler) as server:
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        result = run_passive_analysis(f"http://127.0.0.1:{port}", max_pages=1, timeout=5, ai_provider="none")
        findings = result["findings"]
        generate_json_report(result["final_url"], findings, result["risk"], result["metrics"], result["ai_report"])
        generate_csv_report(findings)
        generate_pdf_report(result["final_url"], findings, result["risk"], result["metrics"], result["ai_report"])
        print(f"smoke ok: score={result['risk']['score']} findings={len(findings)} pages={result['metrics']['pages_crawled']}")
        server.shutdown()


if __name__ == "__main__":
    main()

