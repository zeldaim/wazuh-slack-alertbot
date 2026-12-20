"""전국 K-water 수질(45 시계열, 21일) -> Wazuh 경보 형식 -> ZenSOC 봇의 엔트로피 · dedup · 레벨 필터 · 창 특징.

엔트로피(shannon/apen)와 SourceWindows 는 봇 코드(zen_features.py)를 그대로 import 한다.
dedup · 레벨 필터는 slack_alert.py 의 로직을 이벤트 시각 기준으로 옮긴 복제본이다
(원본은 time.time() 을 써서 시간 단위 데이터를 빨리 돌릴 수 없다).
"""
import csv, json, math, os, random, statistics, sys
from collections import Counter, defaultdict, deque
from datetime import datetime, timedelta, timezone

BOT = os.environ.get("ZEN_BOT_DIR") or os.path.dirname(os.path.dirname(os.path.abspath(__file__)))   # 기본: 이 레포 루트
sys.path.insert(0, BOT)
from zen_features import shannon_entropy, approximate_entropy, SourceWindows  # noqa: E402

VARS = [("ph", "pH", 0.02), ("turbidity_ntu", "탁도", 0.002), ("chlorine_mgl", "잔류염소", 0.02)]  # (열, 이름, 바닥 스케일)
HIST = 72           # 기준선 이력 (시간)
Z_LOG = 3.0         # 이 이상이면 Wazuh 경보로 기록 (레벨 = int(|z|))
MIN_LEVEL = 7       # 봇이 Slack 으로 보내는 최소 레벨


def load(path):
    rows = list(csv.DictReader(open(path, encoding="utf-8")))
    ser = defaultdict(list)
    for r in rows:
        try:
            v = [float(r[c]) for c, _, _ in VARS]
        except ValueError:
            continue
        ser[(r["plant_name"], r["use_kind"], r["plant_code"])].append((datetime.fromisoformat(r["ts"]), v, r["flags"]))
    for k in ser:
        ser[k].sort(key=lambda x: x[0])
    return ser


def inject(vals, start, end, deltas):
    """vals: [[ph,turb,chl],...] 복사본에서 start..end 구간에 deltas={열인덱스: 변화량} 를 더한다 (센서 위조)."""
    for i in range(start, min(end, len(vals))):
        for j, d in deltas.items():
            vals[i][j] += d


def gen_alerts(ser, injections=None):
    """injections: {시계열키: (start, end, {열: delta})}. 반환: 시각순 Wazuh 경보 dict 목록 + 주입 구간 (시각)."""
    injections = injections or {}
    alerts, spans = [], {}
    for idx, (key, items) in enumerate(sorted(ser.items())):
        plant, use, code = key
        ts = [t for t, _, _ in items]
        vals = [list(v) for _, v, _ in items]
        if key in injections:
            s, e, d = injections[key]
            inject(vals, s, e, d)
            spans[key] = (ts[s], ts[min(e, len(ts)) - 1])
        ip = f"10.{code[:2]}.{idx}.1"
        for i in range(HIST, len(vals)):
            for j, (_, name, floor) in enumerate(VARS):
                hist = [vals[k][j] for k in range(i - HIST, i)]
                m = statistics.median(hist)
                mad = statistics.median([abs(h - m) for h in hist])
                s = max(1.4826 * mad, floor)
                z = (vals[i][j] - m) / s
                if abs(z) >= Z_LOG:
                    d = 1 if z > 0 else 2
                    lvl = min(15, int(abs(z)))
                    alerts.append(_alert(ts[i], f"9{j + 1}{d}", lvl, f"{name} {'상승' if d == 1 else '하락'} 편차(기준선 대비)", plant, use, ip, f"AIT-{j}"))
            fl = items[i][2]
            if fl:
                alerts.append(_alert(ts[i], "950", 10, f"수질 기준 표시: {fl}", plant, use, ip, "STD"))
    alerts.sort(key=lambda a: a["timestamp"])
    return alerts, spans


def _alert(t, rid, lvl, desc, plant, use, ip, user):
    utc = (t - timedelta(hours=9)).replace(tzinfo=timezone.utc)   # 자료 시각은 KST
    return {"timestamp": utc.strftime("%Y-%m-%dT%H:%M:%S.000+0000"), "rule": {"id": rid, "level": lvl, "description": desc},
            "agent": {"name": f"{plant}/{use}"}, "data": {"srcip": ip, "dstuser": user}}


def tsec(a):
    return datetime.strptime(a["timestamp"][:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc).timestamp()


def run_bot(alerts, dedup_s, ip_win_h=6, user_win_h=24):
    """봇 로직을 이벤트 시각으로 재생. 반환: Slack 메시지, 엔트로피 시계열, 창 특징 수."""
    win = deque(maxlen=100)
    state, slack, ent = {}, [], []
    windows = SourceWindows(ip_win_h * 3600, user_win_h * 3600)
    nwin = 0

    def flush(now):
        for k in [k for k, v in state.items() if now - v["first"] >= dedup_s]:
            st = state.pop(k)
            if st["n"] > 1:
                slack.append({"t": now, "kind": "rule_summary", "agent": k[1], "rule": k[0], "n": st["n"]})

    for a in alerts:
        now = tsec(a)
        r = a["rule"]
        win.append((str(r["id"]), r["level"], a["data"]["srcip"]))
        if len(win) >= 10:
            ent.append({"t": now, "agent": a["agent"]["name"],
                        "h_rule": shannon_entropy([w[0] for w in win]), "h_level": shannon_entropy([str(w[1]) for w in win]),
                        "h_src": shannon_entropy([w[2] for w in win]), "apen": approximate_entropy([w[1] for w in win])})
        nwin += len(windows.add(a))
        flush(now)
        if r["level"] < MIN_LEVEL:
            continue
        key = (str(r["id"]), a["agent"]["name"])
        if key in state:
            state[key]["n"] += 1
            continue
        state[key] = {"first": now, "n": 1}
        slack.append({"t": now, "kind": "rule", "agent": key[1], "rule": key[0], "level": r["level"]})
    flush(float("inf"))
    return slack, ent


def pct(xs, q):
    xs = sorted(xs)
    return xs[min(len(xs) - 1, int(q * len(xs)))] if xs else float("nan")


def ent_summary(ent):
    out = {}
    for k in ("h_rule", "h_level", "h_src", "apen"):
        v = [e[k] for e in ent]
        out[k] = {"mean": round(statistics.fmean(v), 3), "p1": round(pct(v, .01), 3), "p99": round(pct(v, .99), 3)} if v else None
    return out


def main(csv_path, out_path):
    ser = load(csv_path)
    keys = sorted(ser)
    res = {"series": len(keys), "rows": sum(len(v) for v in ser.values())}

    # ---- E0: 변환만 (공격 없음) ----
    base_alerts, _ = gen_alerts(ser)
    lv = Counter(a["rule"]["level"] for a in base_alerts)
    res["E0"] = {"alerts": len(base_alerts), "level_hist": dict(sorted(lv.items())),
                 "slack_eligible(level>=7)": sum(c for l, c in lv.items() if l >= MIN_LEVEL),
                 "per_plant_alerts": Counter(a["agent"]["name"] for a in base_alerts).most_common(5),
                 "rule_hist": Counter(a["rule"]["id"] for a in base_alerts).most_common(8)}
    res["E0"]["dedup"] = {}
    for name, s in (("60초(원본)", 60), ("1시간", 3600), ("6시간", 6 * 3600), ("24시간", 24 * 3600)):
        sl, ent = run_bot(base_alerts, s)
        res["E0"]["dedup"][name] = {"slack": len(sl), "rule": sum(1 for x in sl if x["kind"] == "rule"), "summary": sum(1 for x in sl if x["kind"] == "rule_summary")}
    sl, ent0 = run_bot(base_alerts, 6 * 3600)
    res["E0"]["entropy(100건 창)"] = ent_summary(ent0)
    res["E0"]["_ent_series"] = [round(e["h_src"], 2) for e in ent0][::max(1, len(ent0) // 60)]

    # ---- E1: 한 시설 위조 (모든 시계열 x 위조 종류) ----
    n = len(next(iter(ser.values())))
    start, dur = n - 24 * 6, 24          # 마지막 6일 전부터 24시간
    attacks = {"pH -0.05": {0: -0.05}, "pH -0.1": {0: -0.1}, "pH -0.3": {0: -0.3}, "pH -0.5": {0: -0.5}, "pH +0.5": {0: 0.5},
               "탁도 +0.01": {1: 0.01}, "탁도 +0.1": {1: 0.1}, "탁도 +0.3": {1: 0.3}, "염소 -0.05": {2: -0.05}, "염소 -0.3": {2: -0.3}}
    e1 = {}

    def win_s(lo, hi):
        f = lambda t: (t - timedelta(hours=9)).replace(tzinfo=timezone.utc).timestamp()
        return f(lo), f(hi) + 3600

    # 대조군: 같은 구간, 위조 없음. 어떤 룰이 레벨별로 이미 울리는지
    ctrl = {}
    for key in keys:
        s0 = len(ser[key]) - 24 * 6
        al, _ = gen_alerts({key: ser[key]}, {key: (s0, s0 + dur, {})})
        _, spans0 = gen_alerts({key: ser[key]}, {key: (s0, s0 + dur, {0: 0.0})})
        lo_s, hi_s = win_s(*spans0[key])
        ctrl[key] = [(a["rule"]["id"], a["rule"]["level"]) for a in al if lo_s <= tsec(a) <= hi_s]
    for an, d in attacks.items():
        (j, dv), = d.items()
        rid = f"9{j + 1}{1 if dv > 0 else 2}"
        det_slack = det_log = c_slack = c_log = 0
        lat = []
        for key in keys:
            s0 = len(ser[key]) - 24 * 6
            al, spans = gen_alerts({key: ser[key]}, {key: (s0, s0 + dur, d)})
            lo_s, hi_s = win_s(*spans[key])
            inw = [a for a in al if lo_s <= tsec(a) <= hi_s and a["rule"]["id"] == rid]   # 위조한 변수 · 방향의 룰만 센다
            if inw:
                det_log += 1
            hi_alerts = [a for a in inw if a["rule"]["level"] >= MIN_LEVEL]
            if hi_alerts:
                det_slack += 1
                lat.append((tsec(hi_alerts[0]) - lo_s) / 3600)
            c_log += any(r == rid for r, _ in ctrl[key])
            c_slack += any(r == rid and l >= MIN_LEVEL for r, l in ctrl[key])
        N = len(keys)
        e1[an] = {"로그 탐지": round(det_log / N, 3), "Slack 탐지": round(det_slack / N, 3),
                  "대조군(위조 없음) 로그": round(c_log / N, 3), "대조군 Slack": round(c_slack / N, 3),
                  "첫 Slack 지연(h, 중앙값)": round(statistics.median(lat), 1) if lat else None}
    res["E1"] = e1
    # 고정 임계값(먹는물 기준) 규칙 - 위조 있음 vs 없음
    rule_hits = {}
    ctrl_fixed = 0
    for key in keys:
        vals = [list(v) for _, v, _ in ser[key]]
        s0 = len(vals) - 24 * 6
        seg = vals[s0:s0 + dur]
        ctrl_fixed += any(not (5.8 <= x[0] <= 8.5) or x[1] > 0.5 or not (0.1 <= x[2] <= 4.0) for x in seg)
    for an, d in attacks.items():
        h = 0
        for key in keys:
            vals = [list(v) for _, v, _ in ser[key]]
            s0 = len(vals) - 24 * 6
            inject(vals, s0, s0 + dur, d)
            seg = vals[s0:s0 + dur]
            if any(not (5.8 <= x[0] <= 8.5) or x[1] > 0.5 or not (0.1 <= x[2] <= 4.0) for x in seg):
                h += 1
        rule_hits[an] = round(h / len(keys), 3)
    rule_hits["대조군(위조 없음)"] = round(ctrl_fixed / len(keys), 3)
    res["E1_fixed_rule"] = rule_hits

    # ---- E2: 동시 다발 위조 (같은 시각 M 개 시설에 pH -0.5) ----
    random.seed(7)
    e2 = {}
    for m in (1, 5, 15, len(keys)):
        picks = random.sample(keys, m)
        inj = {k: (len(ser[k]) - 24 * 6, len(ser[k]) - 24 * 5, {0: -0.5}) for k in picks}
        al, spans = gen_alerts(ser, inj)
        sl, ent = run_bot(al, 6 * 3600)
        t0 = min((lo - timedelta(hours=9)).replace(tzinfo=timezone.utc).timestamp() for lo, _ in spans.values())
        t1 = max((hi - timedelta(hours=9)).replace(tzinfo=timezone.utc).timestamp() for _, hi in spans.values()) + 3600
        during = [e for e in ent if t0 <= e["t"] <= t1]
        sl_w = [x for x in sl if t0 <= x["t"] <= t1]
        c_ent = [e for e in ent0 if t0 <= e["t"] <= t1]                     # 같은 구간, 위조 없음
        c_sl = [x for x in run_bot(base_alerts, 6 * 3600)[0] if t0 <= x["t"] <= t1]
        e2[m] = {"주입 구간 Slack 메시지": len(sl_w), "그중 pH하락 룰(912)": sum(1 for x in sl_w if x["rule"] == "912"),
                 "구간 내 h_src 평균/최소": [round(statistics.fmean(e["h_src"] for e in during), 3), round(min(e["h_src"] for e in during), 3)] if during else None,
                 "구간 내 h_rule 평균": round(statistics.fmean(e["h_rule"] for e in during), 3) if during else None,
                 "구간 내 apen 평균": round(statistics.fmean(e["apen"] for e in during), 3) if during else None,
                 "대조군 구간 Slack": len(c_sl),
                 "대조군 h_src/h_rule/apen 평균": [round(statistics.fmean(e[k] for e in c_ent), 3) for k in ("h_src", "h_rule", "apen")] if c_ent else None,
                 "전체 기간 Slack": len(sl)}
    res["E2"] = e2

    # ---- E3: 신호 자체의 엔트로피 (ApEn 은 위조 방식을 구분하나) ----
    def apen_plant(vals, j, lo, hi):
        return approximate_entropy([v[j] for v in vals[lo:hi]])
    nat, frz, rpl = [], [], []
    for key in keys:
        vals = [list(v) for _, v, _ in ser[key]]
        lo = len(vals) - 24 * 4
        hi = lo + 72
        nat.append(apen_plant(vals, 0, lo, hi))
        f = [list(x) for x in vals]
        for i in range(lo + 12, hi):
            f[i][0] = f[lo + 11][0]                   # 값 동결(마지막 값 고정)
        frz.append(apen_plant(f, 0, lo, hi))
        r = [list(x) for x in vals]
        for i in range(lo + 24, hi):
            r[i][0] = r[i - 24][0] - r[lo + 0][0] + r[lo][0]   # 재생(하루 전 값 복사)
        rpl.append(apen_plant(r, 0, lo, hi))
    res["E3_apen_pH_72h"] = {k: {"mean": round(statistics.fmean(v), 3), "p5": round(pct(v, .05), 3), "p95": round(pct(v, .95), 3)}
                             for k, v in (("자연", nat), ("동결", frz), ("재생(24h 복사)", rpl))}
    res["E3_apen_pH_72h"]["동결이 자연 p5 아래인 시설 비율"] = round(sum(1 for x in frz if x < pct(nat, .05)) / len(frz), 3)
    res["E3_apen_pH_72h"]["재생이 자연 p5 아래인 시설 비율"] = round(sum(1 for x in rpl if x < pct(nat, .05)) / len(rpl), 3)

    json.dump(res, open(out_path, "w", encoding="utf-8"), ensure_ascii=False, indent=1, default=str)
    print(json.dumps({k: v for k, v in res.items() if k != "E0"}, ensure_ascii=False, indent=1, default=str))
    e0 = dict(res["E0"]); e0.pop("_ent_series", None)
    print("E0", json.dumps(e0, ensure_ascii=False, indent=1, default=str))


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
