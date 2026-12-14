FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
RUN apt-get update \
    && apt-get install --no-install-recommends -y git \
    && rm -rf /var/lib/apt/lists/*
COPY requirements.txt .
RUN pip install --no-cache-dir --disable-pip-version-check -r requirements.txt \
    && git -c advice.detachedHead=false clone --depth 1 --branch r2026-07-01 \
         https://github.com/SigmaHQ/sigma.git /catalog \
    && test "$(git -C /catalog rev-parse HEAD)" = 552f3fee420ef232a8e5790c4fae591847e32347
COPY run.py sources.json ./
ENTRYPOINT ["python", "/app/run.py"]