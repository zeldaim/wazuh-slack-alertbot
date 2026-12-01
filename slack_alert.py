"""ZenSOC - Wazuh 경보 → Slack (Phase 1~4) + 출처 · 계정 별 엔트로피 ML 이상탐지 · 대시보드 지표 (Phase 6).

  python3 slack_alert.py [alerts.json 경로] [--from-start]

환경 변수 (.env):
  SLACK_WEBHOOK     없으면 보내지 않고 화면 · ZEN_OUTBOX 파일에만 남긴다 (DRY RUN)
  ZEN_MODEL_DIR     엔트로피 ML 모델 폴더 (기본 entropy_ml/models/quiet - 붐비는 서버면 .../busy, 없으면 ML 끔)
  ML_COOLDOWN_S     같은 IP · 계정의 ML 알림 사이 최소 간격 (기본 900초 - 알림 피로 방지)
  METRICS_ADDR      대시보드 지표를 열 주소 (기본 127.0.0.1:9110, 빈 값이면 끔)
"""
import json
import os
import sys
import threading
import time
from collections import Counter, deque
from http.server import BaseHTTPRequestHandler, HTTPServer

import requests
from dotenv import load_dotenv

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from zen_features import SourceWindows, approximate_entropy, shannon_entropy  # noqa: E402,F401 (shannon/apen 은 예전 이름 그대로 쓰게)
from zen_iforest import Forest  # noqa: E402

load_dotenv()
WEBHOOK = os.environ.get("SLACK_WEBHOOK")

# ── 설정 ─────────────────────────────────────────
DEDUP_WINDOW   = 60
MIN_LEVEL      = 0        # 모든 alert 수집 (정상 트래픽 포함)
WINDOW_SIZE    = 100
ENTROPY_LOG    = os.environ.get("ENTROPY_LOG", "/tmp/entropy_log.jsonl")
OUTBOX         = os.environ.get("ZEN_OUTBOX", "/tmp/zen_outbox.jsonl")
MODEL_DIR      = os.environ.get("ZEN_MODEL_DIR", os.path.join(HERE, "entropy_ml", "models", "quiet"))
ML_COOLDOWN_S  = float(os.environ.get("ML_COOLDOWN_S", "900"))
METRICS_ADDR   = os.environ.get("METRICS_ADDR", "127.0.0.1:9110")

# ── 상태 저장 ────────────────────────────────────
dedup_state  = {}
alert_window = deque(maxlen=WINDOW_SIZE)
windows      = SourceWindows()
ml_last_sent = {}                                   # (kind, key) → 마지막 ML 알림 시각
METRICS = {"alerts": 0, "slack": Counter(), "suppressed": Counter(), "anomalies": Counter(),
           "entropy": {}, "scores": {}, "recent": deque(maxlen=20)}
LOCK = threading.Lock()


def load_models():
    out = {}
    for kind, name in (("ip", "ip"), ("user", "user")):
        path = os.path.join(MODEL_DIR, f"{name}.json")
        if os.path.exists(path):
            out[kind] = Forest.load(path)
    return out


MODELS = load_models()


# ── Slack 보내기 (DRY RUN 포함) ─────────────────────
def post(message: str, kind: str) -> None:
    with LOCK:
        METRICS["slack"][kind] += 1
    record = {"t": time.strftime("%Y-%m-%dT%H:%M:%S"), "kind": kind, "text": message, "dry_run": not WEBHOOK}
    with open(OUTBOX, "a", encoding="utf-8") as f:
        f.write(json.dumps(record, ensure_ascii=False) + "\n")
    if not WEBHOOK:
        print(f"[DRY RUN] {message}", flush=True)
        return
    try:
        r = requests.post(WEBHOOK, json={"text": message}, timeout=5)
        if r.status_code >= 300:
            print(f"Slack 전송 실패 {r.status_code}", flush=True)
    except requests.RequestException as e:          # 보내기 실패가 감시를 멈추게 하지 않는다
        print(f"Slack 전송 실패: {e}", flush=True)


# ── 엔트로피 계산 및 로그 저장 ───────────────────
def compute_and_log_entropy(alert):
    rule_id = str(alert.get("rule", {}).get("id", "0"))
    level   = alert.get("rule", {}).get("level", 0)
    agent   = alert.get("agent", {}).get("name", "Unknown")
    srcip   = alert.get("data", {}).get("srcip", "Unknown")

    alert_window.append({"rule_id": rule_id, "level": level, "agent": agent, "srcip": srcip})
    if len(alert_window) < 10:
        return

    rule_ids = [a["rule_id"] for a in alert_window]
    levels   = [a["level"]   for a in alert_window]
    srcips   = [a["srcip"]   for a in alert_window]

    entropy_data = {
        "timestamp":        time.strftime("%Y-%m-%dT%H:%M:%S"),
        "window_size":      len(alert_window),
        "trigger_rule_id":  rule_id,
        "trigger_agent":    agent,
        "phase":            "normal",   # 나중에 attack으로 수동 구분 가능
        "shannon_rule_id":  round(shannon_entropy(rule_ids), 4),
        "shannon_level":    round(shannon_entropy([str(l) for l in levels]), 4),
        "shannon_srcip":    round(shannon_entropy(srcips), 4),
        "apen_level":       round(approximate_entropy(levels), 4),
    }
    with LOCK:
        METRICS["entropy"] = {k: entropy_data[k] for k in ("shannon_rule_id", "shannon_level", "shannon_srcip", "apen_level")}
    with open(ENTROPY_LOG, "a") as f:
        f.write(json.dumps(entropy_data) + "\n")


# ── 출처 · 계정 별 엔트로피 ML (Phase 6) ────────────
def ml_check(alert, now=None):
    """이 경보가 건드린 IP · 계정의 창 특징을 점수 내고, 이상이면 (쿨다운을 지켜) Slack 에 근거와 함께 알린다."""
    if not MODELS:
        return []
    if now is None:                                     # 쿨다운은 경보 시각 기준 - 재생(빨리 돌리기)과 실제 운영이 같게 동작
        from zen_features import parse
        now = parse(alert)["t"] or time.time()
    sent = []
    for kind, key, feats in windows.add(alert):
        model = MODELS.get(kind)
        if model is None or kind not in feats:
            continue
        score = model.score(feats[kind])
        with LOCK:
            METRICS["scores"][(kind, key)] = (score, time.time())
        if score >= model.threshold:
            continue
        with LOCK:
            METRICS["anomalies"][kind] += 1
        last = ml_last_sent.get((kind, key))
        if last is not None and now - last < ML_COOLDOWN_S:
            with LOCK:
                METRICS["suppressed"]["cooldown"] += 1
            continue
        ml_last_sent[(kind, key)] = now
        why = model.explain(feats[kind])
        who = "출발지 IP" if kind == "ip" else "계정"
        message = (f":rotating_light: *ZenSOC 엔트로피 ML 이상*\n"
                   f"*{who}:* `{key}`\n"
                   f"*점수:* {score:.3f} (문턱 {model.threshold:.3f}, 낮을수록 이상)\n"
                   f"*근거:* " + " · ".join(why) + "\n"
                   f"_같은 {who}는 {int(ML_COOLDOWN_S // 60)}분 동안 다시 알리지 않음_")
        post(message, "ml")
        with LOCK:
            METRICS["recent"].appendleft({"t": time.time(), "kind": kind, "key": key, "score": round(score, 3), "why": why[0] if why else ""})
        sent.append((kind, key, score))
    return sent


# ── 중복 제거 ─────────────────────────────────────
def flush_expired_windows():
    now     = time.time()
    expired = [k for k, v in dedup_state.items() if now - v["first_seen"] >= DEDUP_WINDOW]
    for key in expired:
        state = dedup_state.pop(key)
        if state["count"] > 1:
            send_summary(key, state)


def send_summary(key, state):
    rule_id, agent = key
    emoji   = ":red_circle:" if state["level"] >= 11 else ":large_yellow_circle:"
    message = (f"{emoji} *Wazuh Alert (요약)*\n*Level:* {state['level']}\n*Rule:* {state['desc']}  (`{rule_id}`)\n"
               f"*Agent:* {agent}\n*60초 내 발생 횟수:* {state['count']}회")
    if state["mitre"]:
        message += f"\n*MITRE:* {', '.join(state['mitre'])}"
    post(message, "rule_summary")


# ── 메인 알림 처리 ────────────────────────────────
def send_alert(alert):
    level   = alert.get("rule", {}).get("level", 0)
    desc    = alert.get("rule", {}).get("description", "Unknown")
    rule_id = str(alert.get("rule", {}).get("id", "0"))
    agent   = alert.get("agent", {}).get("name", "Unknown")
    mitre   = alert.get("rule", {}).get("mitre", {}).get("technique", [])

    with LOCK:
        METRICS["alerts"] += 1
    compute_and_log_entropy(alert)      # 엔트로피는 모든 alert 수집
    ml_check(alert)                     # 출처 · 계정 별 ML 도 모든 alert (레벨 낮은 실패도 쌓여야 느린 공격이 보인다)

    if level < 7:   # 룰 알림은 레벨 7 이상만
        return

    flush_expired_windows()
    key = (rule_id, agent)
    now = time.time()
    if key in dedup_state:
        dedup_state[key]["count"] += 1
        return
    dedup_state[key] = {"first_seen": now, "count": 1, "level": level, "desc": desc, "mitre": mitre}

    emoji   = ":red_circle:" if level >= 11 else ":large_yellow_circle:"
    message = f"{emoji} *Wazuh Alert*\n*Level:* {level}\n*Rule:* {desc}  (`{rule_id}`)\n*Agent:* {agent}"
    if mitre:
        message += f"\n*MITRE:* {', '.join(mitre)}"
    post(message, "rule")


# ── 대시보드 지표 (Prometheus 텍스트 형식) ──────────
def _esc(v) -> str:
    return str(v).replace("\\", "\\\\").replace('"', '\\"').replace("\n", " ")[:120]


def render_metrics(now=None) -> str:
    now = time.time() if now is None else now
    out = ["# TYPE zen_alerts_total counter", f"zen_alerts_total {METRICS['alerts']}",
           "# TYPE zen_entropy gauge"]
    with LOCK:
        for k, v in METRICS["entropy"].items():
            out.append(f'zen_entropy{{metric="{k}"}} {v}')
        out.append("# TYPE zen_ml_score gauge")
        for (kind, key), (score, t) in list(METRICS["scores"].items()):
            if now - t > 1800:                      # 30분 조용한 키는 화면에서 뺀다
                METRICS["scores"].pop((kind, key), None)
                continue
            out.append(f'zen_ml_score{{kind="{kind}",key="{_esc(key)}"}} {score:.4f}')
        out.append("# TYPE zen_ml_threshold gauge")
        for kind, m in MODELS.items():
            out.append(f'zen_ml_threshold{{kind="{kind}"}} {m.threshold:.4f}')
        out.append("# TYPE zen_ml_anomalies_total counter")
        for kind in ("ip", "user"):
            out.append(f'zen_ml_anomalies_total{{kind="{kind}"}} {METRICS["anomalies"][kind]}')
        out.append("# TYPE zen_slack_messages_total counter")
        for kind in ("rule", "rule_summary", "ml"):
            out.append(f'zen_slack_messages_total{{type="{kind}"}} {METRICS["slack"][kind]}')
        out.append(f'zen_slack_suppressed_total{{reason="cooldown"}} {METRICS["suppressed"]["cooldown"]}')
        out.append("# TYPE zen_ml_recent_anomaly gauge")
        for r in list(METRICS["recent"])[:10]:
            out.append(f'zen_ml_recent_anomaly{{kind="{r["kind"]}",key="{_esc(r["key"])}",why="{_esc(r["why"])}"}} {r["score"]}')
    out.append(f"zen_ml_models_loaded {len(MODELS)}")
    return "\n".join(out) + "\n"


class _Metrics(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path != "/metrics":
            self.send_response(404)
            self.end_headers()
            return
        body = render_metrics().encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/plain; version=0.0.4")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


def start_metrics():
    if not METRICS_ADDR:
        return
    host, port = METRICS_ADDR.rsplit(":", 1)
    srv = HTTPServer((host, int(port)), _Metrics)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    print(f"대시보드 지표: http://{METRICS_ADDR}/metrics", flush=True)


# ── 파일 감시 ─────────────────────────────────────
def watch_alerts(filepath, from_start=False):
    with open(filepath, "r", encoding="utf-8") as f:
        if not from_start:
            f.seek(0, 2)
        while True:
            line = f.readline()
            if not line:
                flush_expired_windows()
                windows.prune(windows.last_t)              # 오래 조용한 IP · 계정 창을 지운다 (경보 시각 기준)
                time.sleep(1)
                continue
            try:
                alert = json.loads(line)
            except json.JSONDecodeError:
                continue
            send_alert(alert)


if __name__ == "__main__":
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    print(f"ZenSOC 시작 · 웹훅 {'있음' if WEBHOOK else '없음(DRY RUN)'} · ML 모델 {sorted(MODELS) or '없음'} ({MODEL_DIR})", flush=True)
    start_metrics()
    path = args[0] if args else "/var/ossec/logs/alerts/alerts.json"
    while "--wait" in sys.argv and not os.path.exists(path):     # 매니저가 첫 경보를 쓰기 전에는 파일이 없다
        parent = os.path.dirname(path)
        if os.path.isdir(parent) and not os.access(parent, os.R_OK | os.X_OK):
            # '없음'과 '권한 없음'은 다르다 - 예전에는 권한이 없어도 조용히 영원히 기다렸다 (2026-12-01 실제 Wazuh 연결에서 발견)
            sys.exit(f"{parent} 를 읽을 권한이 없다 (Wazuh 경보 폴더는 750 wazuh:wazuh - wazuh 그룹으로 실행할 것)")
        time.sleep(2)
    watch_alerts(args[0] if args else "/var/ossec/logs/alerts/alerts.json", from_start="--from-start" in sys.argv)
