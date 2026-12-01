"""가짜 Slack 웹훅 - 받은 메시지를 파일에 적는다 (진짜 채널에 보내지 않고 봇을 끝까지 시험).

  python entropy_ml/fake_slack.py --port 9999 --out /tmp/slack_received.jsonl
  SLACK_WEBHOOK=http://127.0.0.1:9999/hook python slack_alert.py ...
"""
import argparse
import json
import time
from http.server import BaseHTTPRequestHandler, HTTPServer


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=9999)
    ap.add_argument("--out", required=True)
    a = ap.parse_args()

    class Hook(BaseHTTPRequestHandler):
        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"{}")
            with open(a.out, "a", encoding="utf-8") as f:
                f.write(json.dumps({"t": time.strftime("%H:%M:%S"), **body}, ensure_ascii=False) + "\n")
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"ok")

        def log_message(self, *x):
            pass

    HTTPServer(("127.0.0.1", a.port), Hook).serve_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
