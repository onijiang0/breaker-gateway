FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    TZ=Asia/Shanghai

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir --timeout 5 --retries 1 -r requirements.txt \
    || pip install --no-cache-dir -i https://pypi.tuna.tsinghua.edu.cn/simple -r requirements.txt

COPY app.py .
COPY config.json .
COPY prompts ./prompts
COPY tools ./tools

EXPOSE 8080
CMD ["sh", "-c", "exec python -m uvicorn app:app --host 0.0.0.0 --port ${LISTEN_PORT:-8080} --no-server-header --proxy-headers"]
