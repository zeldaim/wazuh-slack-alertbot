"""합성 경보를 Wazuh alerts.json 처럼 한 줄씩 파일에 써서 실시간 봇을 시연 · 시험한다.

  python entropy_ml/replay.py --out /tmp/alerts.json --scenario slow_spray [--busy] [--speed 60] [--seed 300]

--speed 60 = 경보 시각 기준 1분을 실제 1초에 쓴다 (2시간 스트림 → 2분). 봇의 창 · 쿨다운은 경보 시각 기준이라 결과가 같다.
_label(정답)은 지우고 쓴다 - 봇이 정답을 보지 않게.
"""
import argparse
import json
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
sys.path.insert(0, str(HERE))
import gen_alerts as G  # noqa: E402
from zen_features import parse  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    ap.add_argument("--scenario", choices=list(G.SCENARIOS) + ["none"], default="none")
    ap.add_argument("--busy", action="store_true")
    ap.add_argument("--speed", type=float, default=60.0)
    ap.add_argument("--seed", type=int, default=300)
    a = ap.parse_args()
    alerts, truth = G.stream(a.seed, None if a.scenario == "none" else a.scenario, busy=a.busy)
    print(f"{len(alerts)}개 경보 · 공격 {a.scenario} · 공격 IP {sorted(truth['ips'])[:3]} · 대상 계정 {sorted(truth['users'])[:5]}", flush=True)
    t0, w0 = parse(alerts[0])["t"], time.time()
    with open(a.out, "a", encoding="utf-8") as f:
        for al in alerts:
            wait = (parse(al)["t"] - t0) / a.speed - (time.time() - w0)
            if wait > 0:
                time.sleep(wait)
            al.pop("_label", None)
            f.write(json.dumps(al) + "\n")
            f.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
