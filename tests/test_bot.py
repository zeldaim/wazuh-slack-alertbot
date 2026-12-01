"""실시간 봇 (slack_alert.py) - ML 알림 · 쿨다운 · 실제 HTTP 웹훅 · 대시보드 지표. 표준 라이브러리 + requests 만 필요."""
import importlib
import json
import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "entropy_ml"))
import gen_alerts as G  # noqa: E402


@pytest.fixture
def bot(tmp_path, monkeypatch):
    monkeypatch.setenv("ZEN_OUTBOX", str(tmp_path / "outbox.jsonl"))
    monkeypatch.setenv("ENTROPY_LOG", str(tmp_path / "entropy.jsonl"))
    monkeypatch.setenv("METRICS_ADDR", "")
    monkeypatch.setenv("SLACK_WEBHOOK", "")
    monkeypatch.setenv("ZEN_MODEL_DIR", str(ROOT / "entropy_ml" / "models" / "quiet"))
    import slack_alert
    m = importlib.reload(slack_alert)
    m.WEBHOOK = None
    return m


def outbox(bot):
    p = Path(bot.OUTBOX)
    return [json.loads(l) for l in p.read_text(encoding="utf-8").splitlines()] if p.exists() else []


def test_hydra_raises_one_ml_alert_per_source_thanks_to_cooldown(bot):
    alerts, truth = G.stream(101, "hydra")
    for a in alerts:
        bot.send_alert(a)
    ml = [r for r in outbox(bot) if r["kind"] == "ml"]
    keys = [r["text"].split("`")[1] for r in ml]
    attacker = next(iter(truth["ips"]))
    assert attacker in keys and keys.count(attacker) == 1          # 1,200 개 넘는 공격 경보에도 IP 알림은 한 번 (쿨다운 15분 > 공격 시간)
    assert bot.METRICS["suppressed"]["cooldown"] > 100
    assert "근거:" in ml[0]["text"] and all(r["dry_run"] for r in ml)


def test_normal_stream_sends_no_ml_alert(bot):
    alerts, _ = G.stream(205, None)
    for a in alerts:
        bot.send_alert(a)
    assert [r for r in outbox(bot) if r["kind"] == "ml"] == []


def test_message_really_reaches_a_webhook_over_http(bot):
    got = []

    class Hook(BaseHTTPRequestHandler):
        def do_POST(self):
            got.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
            self.send_response(200)
            self.end_headers()

        def log_message(self, *a):
            pass

    srv = HTTPServer(("127.0.0.1", 0), Hook)
    threading.Thread(target=srv.handle_request, daemon=True).start()
    bot.WEBHOOK = f"http://127.0.0.1:{srv.server_port}/hook"
    bot.post("hello", "ml")
    srv.server_close()
    assert got == [{"text": "hello"}]


def test_metrics_show_entropy_scores_thresholds_and_counts(bot):
    alerts, _ = G.stream(102, "slow_spray")
    for a in alerts:
        bot.send_alert(a)
    text = bot.render_metrics(now=0)                    # now=0 → 방금 점수도 '최근'으로 남는다
    assert 'zen_ml_threshold{kind="ip"}' in text and 'zen_entropy{metric="shannon_rule_id"}' in text
    assert "zen_ml_score{kind=" in text and 'zen_slack_messages_total{type="ml"}' in text
    assert "zen_ml_recent_anomaly{" in text
