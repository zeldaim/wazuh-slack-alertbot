"""합성 Wazuh 경보 스트림 (SSH) - 엔트로피 ML 학습 · 평가용.

실측(entropy_log.jsonl)의 룰 구성을 본떴다: 정상 = 세션 열림/닫힘 5501/5502 · sudo 5402, Hydra 공격 = 5760(sshd 인증 실패) ·
5557(unix_chkpwd) · 5503(PAM 실패) · 5758(최대 시도 초과) · 2502 · 40111(다중 실패). 실측 정상 구간에는 srcip 가 있는 SSH 로그인이
없었는데, IP 별로 보려면 정상 SSH 로그인(5715 · 가끔 오타 5760)이 있어야 해서 넣었다 - **합성이고 실측 분포가 아니다.**

경보 모양: {"timestamp", "rule": {"id", "level", "description"}, "agent": {"name"}, "data": {"srcip", "dstuser"}, "_label"}
_label 은 평가용 정답(정상이면 없음)이고 탐지기는 보지 않는다.
"""
from __future__ import annotations

import random
from datetime import datetime, timedelta, timezone

RULES = {  # id: (level, 설명) - Wazuh 기본 룰셋의 SSH/PAM 계열 (레벨은 기본 룰셋 기준)
    "5501": (3, "PAM: Login session opened."), "5502": (3, "PAM: Login session closed."),
    "5402": (3, "Successful sudo to ROOT executed."), "5715": (3, "sshd: authentication success."),
    "5760": (5, "sshd: authentication failed."), "5557": (5, "unix_chkpwd: Password check failed."),
    "5503": (5, "PAM: User login failed."), "5710": (5, "sshd: Attempt to login using a non-existent user"),
    "5758": (8, "Maximum authentication attempts exceeded."), "2502": (10, "syslog: User missed the password more than one time"),
    "40111": (10, "Multiple authentication failures."),
}
ADMINS = [("10.0.0.11", "alice"), ("10.0.0.12", "bob"), ("10.0.0.13", "carol"), ("10.0.0.14", "deploy"), ("10.0.0.15", "alice")]
COMMON_USERS = ["root", "admin", "test", "oracle", "ubuntu", "postgres", "user", "guest", "ftp", "git", "pi", "mysql", "www", "support"]
AGENT = "localhost.localdomain"


def alert(t: datetime, rid: str, srcip: str | None = None, user: str | None = None, label: str | None = None) -> dict:
    lvl, desc = RULES[rid]
    a = {"timestamp": t.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "+0000", "rule": {"id": rid, "level": lvl, "description": desc},
         "agent": {"name": AGENT}, "data": {}}
    if srcip:
        a["data"]["srcip"] = srcip
    if user:
        a["data"]["dstuser"] = user
    if label:
        a["_label"] = label
    return a


BUSY_ADMINS = [(f"10.0.{i // 50}.{20 + i % 50}", u) for i, u in enumerate(
    [f"{n}{k}" for n in ("dev", "ops", "svc", "qa") for k in range(10)])]


def normal(rng: random.Random, t0: datetime, minutes: float, busy: bool = False) -> list[dict]:
    """관리자 SSH 로그인(가끔 오타 1번) · 세션 · sudo · 크론 세션(srcip 없음).
    busy=False: 실측과 비슷한 조용한 호스트 (관리자 5명, 평균 6분에 한 번 로그인)
    busy=True : 붐비는 점프 서버 (관리자 40명, 평균 30초에 한 번 로그인) - 전역 엔트로피가 묻히는지 보려고"""
    admins, gap = (BUSY_ADMINS, 30) if busy else (ADMINS, 360)
    out, end = [], t0 + timedelta(minutes=minutes)
    t = t0
    while t < end:                                   # 크론 · 로컬 세션 (실측 정상 구간과 같은 3룰 순환)
        t += timedelta(seconds=rng.expovariate(1 / 20))
        out += [alert(t, "5501", user="root"), alert(t + timedelta(seconds=1), "5402", user="root"),
                alert(t + timedelta(seconds=2), "5502", user="root")]
    t = t0
    while t < end:                                   # 관리자 로그인: 평균 6분에 한 번
        t += timedelta(seconds=rng.expovariate(1 / gap))
        ip, user = rng.choice(admins)
        if rng.random() < 0.15:                      # 오타 한두 번
            for _ in range(rng.choice([1, 1, 2])):
                out.append(alert(t, "5760", ip, user))
                t += timedelta(seconds=rng.uniform(3, 9))
        out += [alert(t, "5715", ip, user), alert(t + timedelta(seconds=1), "5501", ip, user)]
        out.append(alert(t + timedelta(seconds=rng.uniform(60, 900)), "5502", ip, user))
    return [a for a in out if datetime.strptime(a["timestamp"][:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc) < end]


def _fail_burst(t, ip, user, label, extra=True):
    """실패 한 번이 남기는 경보 묶음 (sshd + PAM/chkpwd)."""
    out = [alert(t, "5760", ip, user, label), alert(t, "5557", ip, user, label)]
    if extra:
        out.append(alert(t, "5503", ip, user, label))
    return out


def hydra(rng, t0):
    """대량 브루트포스: 한 IP · 한 계정 · 초당 수 회 (실측 Phase 2 와 같은 종류)."""
    ip, out, t = f"203.0.113.{rng.randint(2, 254)}", [], t0
    for i in range(400):
        t += timedelta(seconds=rng.uniform(0.15, 0.4))
        out += _fail_burst(t, ip, "root", "hydra", extra=rng.random() < 0.5)
        if i % 6 == 5:
            out.append(alert(t, "5758", ip, "root", "hydra"))
        if i % 40 == 39:
            out += [alert(t, "2502", ip, "root", "hydra"), alert(t, "40111", ip, "root", "hydra")]
    return out, {"ips": {ip}, "users": {"root"}}


def slow_spray(rng, t0):
    """느린 스프레이: 한 IP 가 흔한 계정 이름을 바꿔 가며 60~120초에 한 번 (레이트 리밋 · 전역 엔트로피 아래)."""
    ip, out, t, tried = f"198.51.100.{rng.randint(2, 254)}", [], t0, set()
    for i in range(30):
        t += timedelta(seconds=rng.uniform(60, 120))
        user = rng.choice(COMMON_USERS)
        tried.add(user)
        out.append(alert(t, "5710" if user not in ("root",) else "5760", ip, user, "slow_spray"))
    return out, {"ips": {ip}, "users": tried}                # 공격받은 계정을 잡는 것도 탐지 (처음엔 빠뜨려 오탐으로 셌다)


def distributed(rng, t0):
    """IP 분산 스프레이: 30개 IP 가 각자 1~2번만, 같은 계정 몇 개(root · admin)를 노린다 - IP 별로 보면 정상과 같다."""
    ips = [f"192.0.2.{rng.randint(2, 254)}" for _ in range(30)]
    out, t = [], t0
    for ip in ips:
        for _ in range(rng.choice([1, 1, 2])):
            t += timedelta(seconds=rng.uniform(20, 70))
            out += _fail_burst(t, ip, rng.choice(["root", "admin"]), "distributed", extra=False)
    return out, {"ips": set(ips), "users": {"root", "admin"}}


def blend(rng, t0):
    """섞기: 진짜 관리자 계정(alice)을 관리자처럼 드물게(5~10분에 한 번) 두세 번 틀리고 쉬는 공격 - 오타와 구분이 어렵다."""
    ip, out, t = f"10.0.0.{rng.randint(40, 90)}", [], t0
    for _ in range(8):
        t += timedelta(seconds=rng.uniform(300, 600))
        for _ in range(rng.choice([2, 3])):
            out.append(alert(t, "5760", ip, "alice", "blend"))
            t += timedelta(seconds=rng.uniform(4, 10))
    return out, {"ips": {ip}, "users": {"alice"}}


SCENARIOS = {"hydra": hydra, "slow_spray": slow_spray, "distributed": distributed, "blend": blend}


def stream(seed: int, scenario: str | None, minutes: float = 120.0, attack_at: float = 40.0, busy: bool = False):
    """정상 배경 minutes 분 + (선택) attack_at 분에 공격 시작. (시간순 경보, 공격 정답)"""
    rng = random.Random(seed)
    t0 = datetime(2026, 5, 4, 6, 0, tzinfo=timezone.utc) + timedelta(days=seed)
    out = normal(rng, t0, minutes, busy)
    truth = {"ips": set(), "users": set(), "start": None}
    if scenario:
        atk, tr = SCENARIOS[scenario](rng, t0 + timedelta(minutes=attack_at))
        out += atk
        truth = {**tr, "start": t0 + timedelta(minutes=attack_at)}
    out.sort(key=lambda a: a["timestamp"])
    return out, truth
