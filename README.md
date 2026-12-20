# ZenSOC — Wazuh Slack Alert Bot

Wazuh SIEM과 Slack을 연동한 실시간 보안 알림 시스템.  
단순 전달을 넘어 **중복 압축 · 엔트로피 기반 이상 탐지 · IP별 행위 ML · 출처/계정 별 엔트로피 ML + 대시보드 + ML 알림**을 단계적으로 구현했다.

---

## 주요 성과

| 항목 | 수치 |
|------|------|
| 알림 압축률 | 32건 → 3건 (90% 감소) |
| 수집 데이터 | 4,069줄 (정상 293 / 공격 3,776) |
| 오탐률 (행위 ML) | 65개 시간 창 중 0건 |
| 탐지 비교 시나리오 | 대량 브루트포스 / 느린 BOLA / IP 분산 |
| 엔트로피 ML (Phase 6, 합성 경보) | 붐비는 서버에서 전역 엔트로피는 느린 스프레이 15/20 · 섞기 1/20 → **출처 · 계정 별 엔트로피 ML 20/20 · 20/20**, 정상 40시간 오탐 2 |

---

## 아키텍처

```
Kali Linux (Hydra SSH 공격)
        │
        ▼
  wazuh-agent (호스트)
        │  alerts.json tail
        ▼
  wazuh-manager (Docker)
        │
        ├─ Rule Level 7+ 필터
        ├─ 중복 제거 (60초 윈도우)
        ├─ Shannon / ApEn 엔트로피 계산 (전역)
        ├─ IP 별 · 계정 별 엔트로피 특징 → IsolationForest (Phase 6, 표준 라이브러리 채점)
        │     └─ 이상이면 근거와 함께 ML 알림 (같은 IP · 계정은 15분 쿨다운)
        ├─────────────────────────────▶ Slack Webhook
        └─ /metrics ──▶ Prometheus ──▶ Grafana 대시보드 (dashboard/)
```

---

## 환경

```
Rocky Linux 9 (Docker)
├── Wazuh 4.9.0
│   ├── wazuh-manager
│   ├── wazuh-dashboard
│   └── wazuh-indexer
└── wazuh-agent (호스트)

Kali Linux (공격 VM)
```

---

## 구현 단계

### Phase 1 — Slack Webhook 연동
- `alerts.json` 실시간 감시 (`tail` 방식)
- Rule Level 7 이상 알림 Slack 전송
- `.env`로 Webhook URL 관리

### Phase 2 — 실제 공격 탐지 확인
- Kali에서 Hydra SSH 브루트포스 실행
- Wazuh 탐지 → Slack 수신 검증

### Phase 3 — 중복 알림 제거
- 중복 판단 키: `(rule_id, agent_name)`
- 60초 고정 윈도우 내 재발생은 카운트 누적
- 윈도우 만료 시 "N회 발생" 요약 1건만 전송
- **결과: 32건 → 3건으로 압축**

### Phase 4 — 엔트로피 계산
- 슬라이딩 윈도우: 최근 100개 alert
- **Shannon Entropy** — rule_id / level / srcip 분포의 다양성
- **Approximate Entropy (ApEn)** — level 수열의 규칙성
- 결과: `entropy_log.jsonl` (4,069줄)

### Phase 5 — 행위 ML 보강 (`behavioral_ml/`)
엔트로피는 전역 스트림 기준이라 느리고 조용한 공격에 취약하다.  
IP별 행위 패턴을 **IsolationForest**로 학습해 사각지대를 보완했다.

| 시나리오 | 엔트로피 | 행위 ML |
|----------|----------|---------|
| 대량 브루트포스 | ✅ | ✅ |
| 느린 BOLA | ⛔ | ✅ |
| 블렌딩 · IP 분산 | ⛔ | ⛔ (미해결) |

### Phase 6 — 출처 · 계정 별 엔트로피 ML + 대시보드 + ML 알림 (`entropy_ml/`, 2026-12-01)
**기능 추가와 고도화를 나눠서 말한다.** 대시보드와 ML 알림 경로는 *기능 추가*다. 탐지가 *고도화*인지는 같은 데이터에서 기존 방법을 이기는지로만 말한다 - 그래서 비교부터 했다.

- **왜:** 전역 엔트로피는 "스트림 전체가 이상하다"만 알고 **누가**인지 모르며, 붐비는 서버에서는 조용한 공격이 정상 다양성에 묻힌다(Phase 5 의 집계 단위 문제).
- **무엇을:** 같은 엔트로피를 **출발지 IP 별 10분 창**(시도한 계정의 엔트로피 · 룰 엔트로피 · 실패율 · 시도 간격의 규칙성)과 **계정 별 30분 창**(그 계정을 두드린 IP 의 엔트로피)으로 계산해 IsolationForest 에 넣는다(`zen_features.py` - 학습과 실시간이 같은 코드).
- **배포:** Wazuh 매니저 컨테이너에는 scikit-learn 이 없다 → 학습한 트리를 JSON 으로 내보내고 **표준 라이브러리로 채점**(`zen_iforest.py`). scikit-learn `score_samples` 와 1e-9 안에서 같은지 시험으로 확인.
- **비교 (`entropy_ml/evaluate.py` → [`entropy_ml/results.md`](entropy_ml/results.md), 합성 SSH 경보, 시나리오마다 20개 · 정상만 40시간, 문턱은 정상 검증에서만):**

  | 붐비는 점프 서버 (관리자 40명) | hydra | 느린 스프레이 | IP 분산 | 섞기 | 정상 40시간 오탐 |
  |---|---|---|---|---|---|
  | A 전역 엔트로피 (기존) | 20 | 15 | 20 | **1** | 1 (어느 IP 인지 모름) |
  | B IP 별 횟수 ML (엔트로피 없이) | 20 | 0 | 0 | 4 | 3 |
  | **C IP · 계정 별 엔트로피 ML** | 20 | **20** | **20** | **20** | 2 |

  조용한 호스트(실측과 비슷)에서는 **A 도 다 잡는다** - 그때 C 의 이득은 '누구인지'와 더 빠른 탐지(느린 스프레이 9.4분 → 6.1분)뿐이다. B 가 거의 못 잡으므로 이득은 ML 이 아니라 **엔트로피 특징**에서 온다.
- **알림:** 이상이면 Slack 에 IP · 계정, 점수, **근거**(정상 중앙값에서 가장 멀리 벗어난 특징)를 보낸다. 같은 키는 15분 쿨다운 - Hydra 경보 1,200개 넘게 와도 그 IP 알림은 1건. 웹훅이 없으면 보내지 않고 파일에만 남긴다(DRY RUN).
- **대시보드 (`dashboard/`):** 봇의 `/metrics` → Prometheus → Grafana. 붐비는 서버 + 느린 스프레이를 세 번 재생한 화면:

  ![ZenSOC 대시보드](docs/dashboard.png)

  세 번 재생하는 동안 가짜 웹훅이 받은 ML 알림 10건 = 공격 IP 3개 x 3 + 공격받은 계정 `root` 1. 정상 관리자 40명에 대한 알림 0.
- **진짜 Wazuh 로 확인 (`wazuh_lab/`, 2026-12-01):** Wazuh manager 4.14.10 이 SSH 인증 로그(`inject_sshd.py`)를 기본 룰셋으로 판정한 `alerts.json` 을 봇이 읽기 전용으로 읽었다. 경보 필드가 봇의 가정(`data.srcip` · `data.dstuser`)과 같음을 확인. 스프레이(계정 바꿔 가며 4~8초 간격, 3분): Wazuh 경보 `5710` 63 · `5715`(정상 로그인) 15 · `5712` 3 → **ML 알림 1건(공격 IP), Wazuh 자체 무차별 대입 룰 5712 보다 6초 먼저**, 정상 관리자 알림 0, 쿨다운 억제 59. 실제 연결에서만 드러난 문제: Wazuh 경보 폴더가 `750 wazuh:wazuh` 라 봇이 못 읽는데 '파일 없음'으로 보고 조용히 기다렸다 → 봇을 wazuh 그룹(읽기만)으로 실행, 권한 없음은 바로 알리고 멈추게 고침. 시연 시간 때문에 스프레이 간격을 줄였으므로 '느림'의 효과는 위 합성 비교가 잰다.
- **이 과정에서 틀렸던 것:** ① 경보 시각을 시간대 없이 읽어 이 PC 의 KST 로 해석 → 첫 평가에서 모든 탐지기가 0/20 (UTC 로 고침). ② 조용한 배경만으로 재니 전역 엔트로피가 다 잡아 Phase 5 와 반대 결론 → 붐비는 배경을 추가해 조건을 나눔. ③ 공격받은 계정을 정답에 안 넣어 맞는 탐지를 오탐으로 셈.
- **다른 도메인에 그대로 넣어 보기 (2026-12-20):** K-water 수질 전국 42 시계열 21일을 Wazuh 경보로 바꿔 이 봇의 엔트로피 · dedup · 레벨 필터에 넣었다. dedup 60초는 시간 단위 데이터에서 압축 0, 룰 엔트로피는 15곳 이상 동시 위조에서만 평상시 범위를 벗어남, 신호 ApEn 은 값 동결 95% 탐지 · 재생 공격 못 봄. 주입한 위조이고 dedup 은 이벤트 시각 복제본이라 한계가 있다 - [`docs/water_data_experiment.md`](docs/water_data_experiment.md)
- **한계:** 합성 경보다(룰 구성은 실측 `entropy_log.jsonl` 을 본떴지만 정상 SSH 로그인은 실측에 없던 것을 넣었다). 계정 모델은 조용한 배경에서 정상 표본이 147개뿐이라 IP 분산을 12/20 만 잡았다. 실제 Wazuh 는 이 PC 의 매니저 컨테이너 한 대 · 짧은 주입 로그로만 확인했다(실제 운영 서버 · 에이전트 아님). 배경이 바뀌면 다시 학습해야 한다(`ZEN_MODEL_DIR`).

---

## 빠른 시작

```bash
# 1. 환경 설정
cp .env.example .env
# SLACK_WEBHOOK 값 입력

# 2. 컨테이너로 복사 및 실행
docker cp slack_alert.py single-node-wazuh.manager-1:/tmp/
docker cp .env single-node-wazuh.manager-1:/tmp/

docker exec -it single-node-wazuh.manager-1 bash
python3 /tmp/slack_alert.py

# 3. 엔트로피 로그 확인
docker cp single-node-wazuh.manager-1:/tmp/entropy_log.jsonl ./
```

엔트로피 ML (Phase 6) 까지 쓰려면 `zen_features.py` · `zen_iforest.py` · `entropy_ml/models/` 도 함께 복사한다 (`ZEN_MODEL_DIR` 로 위치 지정).

**Wazuh 없이 끝까지 시험 (재생 + 가짜 Slack + 대시보드):**
```bash
python entropy_ml/fake_slack.py --port 9999 --out /tmp/slack.jsonl &
SLACK_WEBHOOK=http://127.0.0.1:9999/hook ZEN_MODEL_DIR=entropy_ml/models/busy python slack_alert.py /tmp/alerts.json &
docker compose -f dashboard/docker-compose.yml up -d          # http://127.0.0.1:3010 (admin / change-me-lab-only)
python entropy_ml/replay.py --out /tmp/alerts.json --scenario slow_spray --busy --speed 60
```

**다시 학습 · 비교:**
```bash
pip install --require-hashes -r requirements-dev.lock
python entropy_ml/train.py && python entropy_ml/evaluate.py && python -m pytest tests
```

---

## 파일 구조

```
wazuh-slack-alertbot/
├── slack_alert.py        # 메인 코드 (Phase 1~4)
├── analyze.py            # 엔트로피 분석
├── entropy_log.jsonl     # 수집 데이터 (4,069줄)
├── entropy_analysis.png  # 시각화 결과
├── behavioral_ml/        # Phase 5 — IsolationForest 탐지 (HTTP 합성 트래픽)
├── zen_features.py       # Phase 6 — IP · 계정 별 엔트로피 특징 (학습 · 실시간 공용)
├── zen_iforest.py        # Phase 6 — IsolationForest 표준 라이브러리 채점
├── entropy_ml/           # Phase 6 — 합성 경보 · 학습 · 비교 · 재생 · 가짜 Slack · 모델
├── dashboard/            # Phase 6 — Prometheus + Grafana
├── tests/                # 채점기 = scikit-learn · 봇 알림 · 쿨다운 · 웹훅 · 지표
├── ZenSOC_논문_초안_v2.md # 연구 초안
├── .env.example
├── requirements.txt
└── README.md
```

---

## 엔트로피 로그 형식

```json
{
  "timestamp": "2026-05-04T05:11:40",
  "window_size": 100,
  "trigger_rule_id": "5760",
  "trigger_agent": "localhost.localdomain",
  "phase": "normal",
  "shannon_rule_id": 2.4509,
  "shannon_level": 0.9757,
  "shannon_srcip": 1.0649,
  "apen_level": 0.5703
}
```

---

## 의존성

```bash
pip install -r requirements.txt               # 실시간 봇 (requests · python-dotenv, 버전 고정)
pip install --require-hashes -r requirements-dev.lock   # 학습 · 평가 · 시험 (numpy · scikit-learn · pytest, 해시 고정)
```
