"""정상 경보만으로 IsolationForest 3개를 학습해 JSON 으로 내보낸다 (실시간 봇은 zen_iforest.py 로 sklearn 없이 점수를 낸다).

  python entropy_ml/train.py            → entropy_ml/models/{quiet,busy}/{ip,user,count}.json  (배경마다 자기 정상으로 따로 학습)

  ip    : 출발지 IP 별 10분 창 엔트로피 특징 (zen_features.IP_FEATURES)
  user  : 계정 별 30분 창 (zen_features.USER_FEATURES) - IP 를 나눠 숨는 공격용
  count : 비교용 - 엔트로피 없이 IP 별 횟수 · 실패 수 · 최고 레벨만 (탐지기 B)

학습 = 정상 스트림 시드 0~39, 문턱값 = 다른 정상 스트림 시드 40~54 에서 가장 낮은 점수 (검증 정상에서 경보 0).
시험 시드(100~ · 200~)는 여기서 보지 않는다.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import numpy as np
from sklearn.ensemble import IsolationForest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
sys.path.insert(0, str(HERE))
import gen_alerts as G  # noqa: E402
import zen_features as Z  # noqa: E402

TRAIN_SEEDS = range(0, 40)
VAL_SEEDS = range(40, 55)
SPECS = {"ip": ("ip", Z.IP_FEATURES), "user": ("user", Z.USER_FEATURES), "count": ("count", Z.COUNT_FEATURES)}


def vectors(seeds, busy: bool) -> dict[str, list[list[float]]]:
    out = {k: [] for k in SPECS}
    for s in seeds:
        alerts, _ = G.stream(s, None, busy=busy)
        w = Z.SourceWindows()
        for a in alerts:
            for _, _, feats in w.add(a):
                for name, (grp, cols) in SPECS.items():
                    if grp in feats:
                        out[name].append([feats[grp][c] for c in cols])
    return out


def export(model: IsolationForest, cols: list[str], X: np.ndarray, threshold: float) -> dict:
    trees = []
    sub = model._max_features != X.shape[1]
    for est, feats in zip(model.estimators_, model.estimators_features_):
        t = est.tree_
        tree = {"left": t.children_left.tolist(), "right": t.children_right.tolist(), "feature": t.feature.tolist(),
                "threshold": t.threshold.tolist(), "n": t.n_node_samples.tolist()}
        if sub:
            tree["features"] = [int(f) for f in feats]
        trees.append(tree)
    q1, med, q3 = np.percentile(X, [25, 50, 75], axis=0)
    return {"features": cols, "max_samples": int(model.max_samples_), "threshold": threshold, "trees": trees,
            "scale": {c: [float(med[i]), float(q3[i] - q1[i])] for i, c in enumerate(cols)},
            "trained_on": {"normal_seeds": list(TRAIN_SEEDS), "vectors": int(len(X)), "val_seeds": list(VAL_SEEDS)}}


def main() -> int:
    for bg, busy in (("quiet", False), ("busy", True)):
        tr, va = vectors(TRAIN_SEEDS, busy), vectors(VAL_SEEDS, busy)
        (HERE / "models" / bg).mkdir(parents=True, exist_ok=True)
        for name, (_, cols) in SPECS.items():
            X, V = np.array(tr[name]), np.array(va[name])
            m = IsolationForest(n_estimators=100, max_samples=256, random_state=0).fit(X)
            thr = float(m.score_samples(V).min()) - 1e-9          # 검증 정상의 가장 낮은 점수보다 아래만 경보
            doc = export(m, cols, X, thr)
            doc["background"] = bg
            (HERE / "models" / bg / f"{name}.json").write_text(json.dumps(doc), encoding="utf-8")
            print(f"{bg:5s} {name:5s} 학습 {len(X):5d}개 · 검증 {len(V):5d}개 · 문턱 {thr:.4f}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
