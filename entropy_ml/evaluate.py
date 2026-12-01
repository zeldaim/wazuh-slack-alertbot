"""같은 합성 경보 스트림에서 탐지기 3개를 비교한다 (표준 라이브러리만 - 운영과 같은 zen_iforest 채점기로 잰다).

  python entropy_ml/evaluate.py         → entropy_ml/results.md · results.json

  A 전역 엔트로피 (ZenSOC 기존): 최근 경보 100개의 rule/level/srcip Shannon 이 정상 기준에서 벗어나 20개 연속 유지되면 경보
  B IP 별 횟수 ML: 엔트로피 없이 횟수 · 실패 수 · 최고 레벨 (models/count.json)
  C IP 별 · 계정 별 엔트로피 ML (이번에 추가): models/ip.json + models/user.json

문턱값은 모두 학습 · 검증 정상 시드(0~54)에서만 정했다. 시험 = 시나리오마다 시드 100~119, 정상만 = 시드 200~219 (2시간씩).
탐지 = 공격 시작 뒤 공격 IP · 공격 대상 계정이(A 는 전역 경보가) 한 번이라도 걸림. 오탐 = 정상 IP · 계정이 처음 걸린 횟수(같은 키는 한 번).
"""
from __future__ import annotations

import json
import statistics
import sys
from collections import deque
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
sys.path.insert(0, str(HERE))
import gen_alerts as G  # noqa: E402
import zen_features as Z  # noqa: E402
import zen_iforest as F  # noqa: E402

WIN, RUN = 100, 20
TEST_SEEDS = range(100, 120)
NORMAL_SEEDS = range(200, 220)
CAL_SEEDS = range(0, 55)


# ── A: 전역 엔트로피 ──
def global_series(alerts):
    q = deque(maxlen=WIN)
    for a in alerts:
        e = Z.parse(a)
        q.append((e["rule"], str(e["level"]), e["ip"] or "Unknown"))
        if len(q) == WIN:
            yield e["t"], [Z.shannon_entropy([x[i] for x in q]) for i in range(3)]


class GlobalEntropy:
    def __init__(self, busy: bool):
        self.busy = busy

    def fit(self):
        rows = [v for s in CAL_SEEDS[:40] for _, v in global_series(G.stream(s, None, busy=self.busy)[0])]
        self.mu = [statistics.fmean(r[i] for r in rows) for i in range(3)]
        self.sd = [statistics.pstdev([r[i] for r in rows]) or 1e-6 for i in range(3)]
        self.k = max((r for s in CAL_SEEDS[40:] for _, r in self._sustained(G.stream(s, None, busy=self.busy)[0])), default=0) + 1e-9
        return self

    def _sustained(self, alerts):
        buf = deque(maxlen=RUN)
        for t, v in global_series(alerts):
            buf.append(max(abs(v[i] - self.mu[i]) / self.sd[i] for i in range(3)))
            if len(buf) == RUN:
                yield t, min(buf)

    def flags(self, alerts):
        return [t for t, r in self._sustained(alerts) if r > self.k]


# ── B · C: 출발지 · 계정 별 ML ──
def ml_flags(alerts, models: dict[str, F.Forest], groups: dict[str, str]):
    """[(t, 종류, 키)] - groups: 특징 묶음 이름 → 모델 이름."""
    w = Z.SourceWindows()
    out = []
    for a in alerts:
        for kind, key, feats in w.add(a):
            for grp, mname in groups.items():
                if grp in feats and models[mname].is_anomaly(feats[grp]):
                    out.append((Z.parse(a)["t"], kind, key))
    return out


def score_keys(flags, truth):
    start = truth["start"].timestamp() if truth["start"] else None
    hit = [t for t, kind, key in flags if start and t >= start and ((kind == "ip" and key in truth["ips"]) or (kind == "user" and key in truth["users"]))]
    fp = {(kind, key) for t, kind, key in flags if not ((kind == "ip" and key in truth["ips"]) or (kind == "user" and key in truth["users"]))}
    return (min(hit) - start if hit else None), len(fp)


def evaluate(bg: str, busy: bool) -> tuple[dict, dict]:
    models = {n: F.Forest.load(str(HERE / "models" / bg / f"{n}.json")) for n in ("ip", "user", "count")}
    A = GlobalEntropy(busy).fit()
    groups = {"B": {"count": "count"}, "C": {"ip": "ip", "user": "user"}}
    res = {d: {sc: {"detected": 0, "delays": [], "fp": 0} for sc in G.SCENARIOS} for d in ("A", "B", "C")}
    for sc in G.SCENARIOS:
        for s in TEST_SEEDS:
            alerts, truth = G.stream(s, sc, busy=busy)
            start = truth["start"].timestamp()
            fa = [t for t in A.flags(alerts) if t >= start]
            res["A"][sc]["detected"] += bool(fa)
            if fa:
                res["A"][sc]["delays"].append(fa[0] - start)
            for d in ("B", "C"):
                delay, fp = score_keys(ml_flags(alerts, models, groups[d]), truth)
                res[d][sc]["detected"] += delay is not None
                res[d][sc]["fp"] += fp
                if delay is not None:
                    res[d][sc]["delays"].append(delay)
    normal_fp = {"A": 0, "B": 0, "C": 0}
    for s in NORMAL_SEEDS:
        alerts, truth = G.stream(s, None, busy=busy)
        normal_fp["A"] += len(A.flags(alerts)) > 0
        for d in ("B", "C"):
            normal_fp[d] += score_keys(ml_flags(alerts, models, groups[d]), truth)[1]
    return res, normal_fp


def main() -> int:
    n, hours = len(TEST_SEEDS), len(NORMAL_SEEDS) * 2
    names = {"A": "A 전역 엔트로피 (기존)", "B": "B IP 별 횟수 ML", "C": "C IP · 계정 별 엔트로피 ML (추가)"}
    lines = ["# 엔트로피 ML 비교 (합성 Wazuh SSH 경보, `entropy_ml/evaluate.py`)", "",
             f"시나리오마다 시험 스트림 {n}개(2시간, 40분에 공격 시작). 문턱값은 배경마다 학습 · 검증 정상(시드 0~54)에서만. "
             f"정상만 스트림 {len(NORMAL_SEEDS)}개({hours}시간)로 오탐. 칸 = 잡은 스트림 수 / {n} (괄호: 공격 시작부터 첫 경보까지 중앙값)."]
    dump = {}
    for bg, busy, title in (("quiet", False, "조용한 호스트 (관리자 5명, 평균 6분에 로그인 - 실측과 비슷)"),
                            ("busy", True, "붐비는 점프 서버 (관리자 40명, 평균 30초에 로그인)")):
        res, normal_fp = evaluate(bg, busy)
        dump[bg] = {"results": res, "normal_fp": normal_fp}
        lines += ["", f"## {title}", "", "| 탐지기 | " + " | ".join(G.SCENARIOS) + " | 정상만: 오탐 | 공격 스트림 속 정상 키 오탐 |",
                  "|---|" + "---|" * (len(G.SCENARIOS) + 2)]
        for d in ("A", "B", "C"):
            cells = []
            for sc in G.SCENARIOS:
                r = res[d][sc]
                dl = f" ({statistics.median(r['delays']) / 60:.1f}분)" if r["delays"] else ""
                cells.append(f"{r['detected']}{dl}")
            unit = "스트림" if d == "A" else "키"
            inner = "-" if d == "A" else str(sum(res[d][sc]["fp"] for sc in G.SCENARIOS))
            lines.append(f"| {names[d]} | " + " | ".join(cells) + f" | {normal_fp[d]} {unit} / {hours}시간 | {inner} |")
    lines += ["", "_합성 데이터이며 실제 Wazuh 수집이 아니다. 시나리오 정의는 `gen_alerts.py`. A 는 '전역 스트림이 이상하다'만 알려 주고 어느 IP 인지는 모른다._"]
    md = "\n".join(lines) + "\n"
    print(md)
    (HERE / "results.md").write_text(md, encoding="utf-8", newline="\n")      # OS 와 무관하게 같은 바이트 (CI 재현성 비교)
    (HERE / "results.json").write_text(json.dumps(dump, ensure_ascii=False, default=str, indent=1), encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
