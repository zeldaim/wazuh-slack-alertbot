"""SSH 인증 로그(syslog 형식)를 wazuh_lab/logs/auth.log 에 써서 진짜 Wazuh 룰(sshd · PAM 디코더)이 경보를 만들게 한다.

  python wazuh_lab/inject_sshd.py --scenario normal|spray|hydra [--minutes 3]

합성 경보(gen_alerts.py)와 달리 경보의 룰 ID · 필드(srcip · dstuser)를 Wazuh 가 직접 정한다 - 봇이 가정한 필드가 진짜인지 보는 것이 목적.
실제 시간으로 흐르므로 '느린' 공격은 시연 시간에 맞게 간격을 줄였다(spray: 4~8초). 느림 자체의 효과는 entropy_ml/evaluate.py 가 잰다.
"""
import argparse
import random
import time
from datetime import datetime
from pathlib import Path

LOG = Path(__file__).resolve().parent / "logs" / "auth.log"
ADMINS = [("10.0.0.11", "alice"), ("10.0.0.12", "bob"), ("10.0.0.13", "carol"), ("10.0.0.14", "deploy")]
USERS = ["admin", "test", "oracle", "ubuntu", "postgres", "user", "guest", "ftp", "git", "pi", "mysql", "www", "support"]


def line(msg: str) -> str:
    t = datetime.now()
    return f"{t:%b} {t.day:2d} {t:%H:%M:%S} zenhost sshd[{random.randint(1000, 60000)}]: {msg}\n"


def write(*msgs: str) -> None:
    with LOG.open("a", encoding="utf-8", newline="\n") as f:
        for m in msgs:
            f.write(line(m))


def normal_once(rng) -> None:
    ip, user = rng.choice(ADMINS)
    port = rng.randint(40000, 65000)
    if rng.random() < 0.15:
        write(f"Failed password for {user} from {ip} port {port} ssh2")
    write(f"Accepted password for {user} from {ip} port {port} ssh2")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--scenario", choices=["normal", "spray", "hydra"], default="normal")
    ap.add_argument("--minutes", type=float, default=3.0)
    ap.add_argument("--seed", type=int, default=7)
    a = ap.parse_args()
    rng = random.Random(a.seed)
    LOG.parent.mkdir(exist_ok=True)
    LOG.touch()
    end = time.time() + a.minutes * 60
    atk = f"198.51.100.{rng.randint(2, 254)}" if a.scenario == "spray" else f"203.0.113.{rng.randint(2, 254)}"
    print(f"{a.scenario} · {a.minutes}분 · 공격 IP {atk if a.scenario != 'normal' else '-'} → {LOG}", flush=True)
    nxt_normal = time.time()
    while time.time() < end:
        if time.time() >= nxt_normal:                 # 정상 관리자 로그인은 늘 흐른다 (평균 20초)
            normal_once(rng)
            nxt_normal = time.time() + rng.expovariate(1 / 20)
        if a.scenario == "spray":                     # 한 IP 가 계정 이름을 바꿔 가며 (Invalid user → Failed password)
            u, port = rng.choice(USERS), rng.randint(40000, 65000)
            write(f"Invalid user {u} from {atk} port {port}", f"Failed password for invalid user {u} from {atk} port {port} ssh2")
            time.sleep(rng.uniform(4, 8))
        elif a.scenario == "hydra":                   # 한 IP · root · 초당 몇 번
            write(f"Failed password for root from {atk} port {rng.randint(40000, 65000)} ssh2")
            time.sleep(rng.uniform(0.15, 0.4))
        else:
            time.sleep(1)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
