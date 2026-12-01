"""zen_iforest (표준 라이브러리 채점) 가 scikit-learn score_samples 와 같은 값을 내는가 - 다르면 운영 점수와 평가 점수가 어긋난다."""
import json
import sys
from pathlib import Path

import numpy as np
import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "entropy_ml"))
sklearn = pytest.importorskip("sklearn")
from sklearn.ensemble import IsolationForest  # noqa: E402

import train  # noqa: E402
import zen_iforest  # noqa: E402


@pytest.mark.parametrize("max_features", [1.0, 0.6])        # 0.6 = 나무마다 특징 부분집합 (features 매핑 경로)
def test_pure_python_score_equals_sklearn(max_features):
    rng = np.random.default_rng(0)
    X = rng.normal(size=(500, 5))
    m = IsolationForest(n_estimators=50, max_samples=128, max_features=max_features, random_state=1).fit(X)
    cols = [f"f{i}" for i in range(5)]
    f = zen_iforest.Forest(json.loads(json.dumps(train.export(m, cols, X, -0.6))))
    Q = np.vstack([X[:20], rng.normal(loc=4, size=(10, 5))])
    want = m.score_samples(Q)
    got = [f.score(dict(zip(cols, q))) for q in Q]
    assert np.allclose(got, want, atol=1e-9)


def test_shipped_models_load_and_flag_an_obvious_outlier():
    f = zen_iforest.Forest.load(str(ROOT / "entropy_ml" / "models" / "quiet" / "ip.json"))
    normal = {c: v[0] for c, v in f.scale.items()}                       # 정상 중앙값
    burst = {**normal, "log_n": 7.0, "fail_ratio": 1.0, "max_level": 10 / 15, "gap_cv": 0.1}
    assert not f.is_anomaly(normal) and f.is_anomaly(burst)
    assert f.explain(burst)[0].startswith(("log_n", "fail_ratio", "max_level", "gap_cv"))
