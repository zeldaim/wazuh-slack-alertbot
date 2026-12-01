"""ZenSOC Grafana 대시보드 JSON 만들기 → dashboard/grafana/dashboards/zensoc.json

  python dashboard/make_dashboard.py
"""
import json
from pathlib import Path

DS = {"type": "prometheus", "uid": "prom"}


def panel(pid, title, kind, x, y, w, h, targets, **extra):
    p = {"id": pid, "title": title, "type": kind, "datasource": DS, "gridPos": {"x": x, "y": y, "w": w, "h": h},
         "targets": [{"refId": chr(65 + i), "datasource": DS, **t} for i, t in enumerate(targets)]}
    p.update(extra)
    return p


panels = [
    panel(1, "경보 수 (분당, 재생 시 배속만큼 많아 보임)", "stat", 0, 0, 6, 4, [{"expr": "sum(rate(zen_alerts_total[1m])) * 60"}], fieldConfig={"defaults": {"decimals": 0}}),
    panel(2, "ML 이상 판정 (최근 1시간)", "stat", 6, 0, 6, 4, [{"expr": "sum(increase(zen_ml_anomalies_total[1h]))"}],
          fieldConfig={"defaults": {"decimals": 0, "thresholds": {"mode": "absolute", "steps": [{"color": "green", "value": None}, {"color": "red", "value": 1}]}}}),
    panel(3, "Slack 으로 보낸 ML 알림", "stat", 12, 0, 6, 4, [{"expr": 'sum(zen_slack_messages_total{type="ml"})'}]),
    panel(4, "쿨다운으로 억제한 알림 (알림 피로 방지)", "stat", 18, 0, 6, 4, [{"expr": "sum(zen_slack_suppressed_total)"}]),
    panel(5, "출처 · 계정 별 ML 점수 (낮을수록 이상, 점선 = 문턱)", "timeseries", 0, 4, 14, 9,
          [{"expr": "bottomk(8, zen_ml_score)", "legendFormat": "{{kind}} {{key}}"},
           {"expr": "zen_ml_threshold", "legendFormat": "문턱 {{kind}}"}],
          fieldConfig={"defaults": {"custom": {"lineWidth": 1}}, "overrides": [
              {"matcher": {"id": "byRegexp", "options": "문턱.*"},
               "properties": [{"id": "custom.lineStyle", "value": {"fill": "dash", "dash": [8, 6]}}, {"id": "color", "value": {"mode": "fixed", "fixedColor": "red"}}]}]}),
    panel(6, "전역 엔트로피 (기존 ZenSOC, 최근 경보 100개)", "timeseries", 14, 4, 10, 9,
          [{"expr": "zen_entropy", "legendFormat": "{{metric}}"}]),
    panel(7, "최근 ML 이상 (근거 = 정상 중앙값에서 가장 멀리 벗어난 특징)", "table", 0, 13, 14, 8,
          [{"expr": "zen_ml_recent_anomaly", "instant": True, "format": "table"}],
          transformations=[{"id": "organize", "options": {"excludeByName": {"Time": True, "__name__": True, "instance": True, "job": True},
                                                            "renameByName": {"kind": "종류", "key": "IP · 계정", "why": "근거", "Value": "점수"}}}]),
    panel(8, "Slack 메시지 (분당, 종류별)", "timeseries", 14, 13, 10, 8,
          [{"expr": "rate(zen_slack_messages_total[1m]) * 60", "legendFormat": "{{type}}"}]),
]
doc = {"title": "ZenSOC - 엔트로피 ML 이상탐지", "uid": "zensoc", "schemaVersion": 39, "time": {"from": "now-30m", "to": "now"},
       "refresh": "5s", "panels": panels}
out = Path(__file__).resolve().parent / "grafana" / "dashboards" / "zensoc.json"
out.write_text(json.dumps(doc, ensure_ascii=False, indent=1), encoding="utf-8")
print(out)
