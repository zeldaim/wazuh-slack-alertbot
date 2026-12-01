"""ZenSOC 엔트로피 특징 - 실시간 봇(slack_alert.py)과 오프라인 학습 · 평가(entropy_ml/)가 **같은 코드**를 쓴다.
표준 라이브러리만 쓴다 (Wazuh 매니저 컨테이너에 그대로 복사해 돌리게).

집계 단위 두 가지 (전역 엔트로피의 사각지대 - 느린 · 분산 공격 - 를 메우려고, behavioral_ml/README 참고):
  출발지(IP) 별 10분 창  : 이 IP 가 얼마나 · 얼마나 다양한 계정을 · 얼마나 규칙적으로 두드리나
  계정(dstuser) 별 30분 창: 이 계정을 얼마나 많은 IP 가 두드리나 (IP 를 나눠 숨는 공격)
"""
from __future__ import annotations

import math
from collections import Counter, defaultdict, deque

FAIL_RULES = {"5760", "5557", "5503", "5710", "5758", "2502", "40111", "5712", "5716"}
IP_WINDOW_S = 600
USER_WINDOW_S = 1800
IP_FEATURES = ["log_n", "fail_ratio", "h_user", "log_users", "h_rule", "max_level", "gap_cv"]
USER_FEATURES = ["log_n", "fail_ratio", "h_src", "log_srcs"]
COUNT_FEATURES = ["log_n", "log_fail", "max_level"]          # 비교용: 엔트로피 없이 횟수만 (탐지기 B)


def shannon_entropy(values) -> float:
    if not values:
        return 0.0
    counts = Counter(values)
    total = len(values)
    return -sum((c / total) * math.log2(c / total) for c in counts.values()) + 0.0


def approximate_entropy(values, m=2, r_ratio=0.2) -> float:
    n = len(values)
    if n < m + 2:
        return 0.0
    mean = sum(values) / n
    std = (sum((v - mean) ** 2 for v in values) / n) ** 0.5
    r = r_ratio * std if std > 0 else 1e-6

    def phi(k):
        t = [values[i:i + k] for i in range(n - k + 1)]
        cs = [sum(1 for s in t if max(abs(a[j] - s[j]) for j in range(k)) <= r) / (n - k + 1) for a in t]
        return sum(math.log(c) for c in cs if c > 0) / (n - k + 1)

    return abs(phi(m) - phi(m + 1))


def parse(alert: dict) -> dict:
    """Wazuh 경보 → 필요한 필드만. 시각은 유닉스 초."""
    from datetime import datetime, timezone
    ts = alert.get("timestamp", "")
    try:
        # Wazuh 경보 시각은 UTC(+0000). 시간대 없이 .timestamp() 하면 이 PC 의 현지 시각(KST)으로 읽혀 9시간 어긋난다
        # (처음 평가에서 모든 경보가 '공격 시작 전'으로 판정된 원인 - 2026-12-01)
        t = datetime.strptime(ts[:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc).timestamp() + (float("0." + ts[20:23]) if ts[19:20] == "." else 0.0)
    except ValueError:
        t = 0.0
    rule = alert.get("rule", {})
    data = alert.get("data", {})
    return {"t": t, "rule": str(rule.get("id", "0")), "level": int(rule.get("level", 0) or 0),
            "ip": data.get("srcip"), "user": data.get("dstuser") or data.get("srcuser")}


def ip_features(evs: list[dict]) -> dict:
    n = len(evs)
    fails = sum(1 for e in evs if e["rule"] in FAIL_RULES)
    times = sorted(e["t"] for e in evs)
    gaps = [b - a for a, b in zip(times, times[1:]) if b - a > 0.5]          # 같은 시도의 동시 경보(sshd+PAM)는 한 번으로
    gap_cv = (math.sqrt(sum((g - sum(gaps) / len(gaps)) ** 2 for g in gaps) / len(gaps)) / (sum(gaps) / len(gaps))) if len(gaps) >= 3 else 1.0
    users = [e["user"] for e in evs if e["user"]]
    return {"log_n": math.log1p(n), "fail_ratio": fails / n if n else 0.0, "h_user": shannon_entropy(users),
            "log_users": math.log1p(len(set(users))), "h_rule": shannon_entropy([e["rule"] for e in evs]),
            "max_level": max((e["level"] for e in evs), default=0) / 15.0, "gap_cv": min(gap_cv, 3.0)}


def user_features(evs: list[dict]) -> dict:
    n = len(evs)
    fails = sum(1 for e in evs if e["rule"] in FAIL_RULES)
    srcs = [e["ip"] for e in evs if e["ip"]]
    return {"log_n": math.log1p(n), "fail_ratio": fails / n if n else 0.0, "h_src": shannon_entropy(srcs), "log_srcs": math.log1p(len(set(srcs)))}


def count_features(evs: list[dict]) -> dict:
    fails = sum(1 for e in evs if e["rule"] in FAIL_RULES)
    return {"log_n": math.log1p(len(evs)), "log_fail": math.log1p(fails), "max_level": max((e["level"] for e in evs), default=0) / 15.0}


class SourceWindows:
    """경보를 하나씩 넣으면, 그 경보가 건드린 출발지 · 계정의 현재 창 특징을 돌려준다."""

    def __init__(self, ip_window_s: float = IP_WINDOW_S, user_window_s: float = USER_WINDOW_S):
        self.ipw, self.uw = ip_window_s, user_window_s
        self.by_ip: dict[str, deque] = defaultdict(deque)
        self.by_user: dict[str, deque] = defaultdict(deque)
        self.last_t = 0.0                                           # 마지막으로 본 경보 시각 (정리 기준)

    @staticmethod
    def _trim(q: deque, now: float, span: float) -> None:
        while q and now - q[0]["t"] > span:
            q.popleft()

    def add(self, alert: dict) -> list[tuple[str, str, dict]]:
        """[(종류 'ip'|'user', 키, 특징)] - 출발지 · 계정이 있는 경보만."""
        e = parse(alert)
        self.last_t = max(self.last_t, e["t"])
        out = []
        if e["ip"]:
            q = self.by_ip[e["ip"]]
            q.append(e)
            self._trim(q, e["t"], self.ipw)
            out.append(("ip", e["ip"], {"ip": ip_features(list(q)), "count": count_features(list(q))}))
        if e["user"] and e["rule"] in FAIL_RULES:               # 계정 창은 실패만 (정상 로그인으로 희석되지 않게)
            q = self.by_user[e["user"]]
            q.append(e)
            self._trim(q, e["t"], self.uw)
            out.append(("user", e["user"], {"user": user_features(list(q))}))
        return out

    def prune(self, now: float) -> None:
        """오래 조용한 키는 지운다 (메모리)."""
        for d, span in ((self.by_ip, self.ipw), (self.by_user, self.uw)):
            for k in [k for k, q in d.items() if not q or now - q[-1]["t"] > span]:
                d.pop(k, None)
