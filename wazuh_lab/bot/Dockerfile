# ZenSOC 봇 - 실행 의존성만 (requests · python-dotenv), 하위까지 해시 고정. 학습용 numpy · scikit-learn 은 넣지 않는다 (채점은 zen_iforest.py).
FROM python:3.12-slim@sha256:191083cdf6c7bda8c76158983163ead5d5cf7b77cf3033e805bb0f5296f51b4b
WORKDIR /app
COPY requirements.lock .
RUN pip install --no-cache-dir --require-hashes -r requirements.lock
COPY slack_alert.py zen_features.py zen_iforest.py ./
COPY entropy_ml/models ./entropy_ml/models
RUN useradd -m zen
USER zen
ENV PYTHONUNBUFFERED=1
