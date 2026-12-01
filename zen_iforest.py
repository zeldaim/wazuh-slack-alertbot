"""IsolationForest 점수를 표준 라이브러리만으로 (Wazuh 매니저 컨테이너에는 scikit-learn 이 없다).

학습은 entropy_ml/train.py 가 scikit-learn 으로 하고, 나무 구조를 JSON 으로 내보낸다. 여기서는 그 JSON 으로
scikit-learn 의 score_samples 와 **같은 값**을 계산한다 (tests/test_iforest.py 가 1e-9 안에서 같은지 확인).
점수가 낮을수록 이상하다 (score_samples 와 같은 방향).
"""
from __future__ import annotations

import json
import math

EULER = 0.5772156649015329


def _c(n: float) -> float:
    """n 개 표본에서 실패 탐색의 평균 경로 길이 (scikit-learn _average_path_length 와 같음)."""
    if n <= 1:
        return 0.0
    if n == 2:
        return 1.0
    return 2.0 * (math.log(n - 1.0) + EULER) - 2.0 * (n - 1.0) / n


class Forest:
    def __init__(self, model: dict):
        self.trees = model["trees"]
        self.features = model["features"]
        self.max_samples = model["max_samples"]
        self.threshold = model.get("threshold")
        self.scale = model.get("scale")              # 특징별 정상 중앙값 · 범위 (근거 설명용)

    @classmethod
    def load(cls, path: str) -> "Forest":
        with open(path, encoding="utf-8") as f:
            return cls(json.load(f))

    def _depth(self, tree: dict, x: list[float]) -> float:
        node, depth = 0, 0.0
        left, right, feat, thr, nss = tree["left"], tree["right"], tree["feature"], tree["threshold"], tree["n"]
        sub = tree.get("features")                   # max_features < 1 이면 나무마다 쓰는 특징 부분집합
        while left[node] != -1:
            v = x[sub[feat[node]]] if sub else x[feat[node]]
            node = left[node] if v <= thr[node] else right[node]
            depth += 1.0
        return depth + _c(nss[node])

    def score(self, feats: dict) -> float:
        x = [float(feats[f]) for f in self.features]
        mean_depth = sum(self._depth(t, x) for t in self.trees) / len(self.trees)
        return -(2.0 ** (-mean_depth / _c(self.max_samples)))

    def is_anomaly(self, feats: dict) -> bool:
        return self.threshold is not None and self.score(feats) < self.threshold

    def explain(self, feats: dict, top: int = 3) -> list[str]:
        """정상 범위(중앙값 · 사분위 폭)에서 가장 멀리 벗어난 특징 몇 개 - 운전원에게 보여 줄 근거."""
        if not self.scale:
            return []
        dev = []
        for f in self.features:
            med, iqr = self.scale[f]
            dev.append((abs(float(feats[f]) - med) / (iqr or 1e-3), f, float(feats[f]), med))
        return [f"{f}={v:.2f} (정상 중앙값 {m:.2f})" for _, f, v, m in sorted(dev, reverse=True)[:top]]
