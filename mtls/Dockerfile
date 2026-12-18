FROM python:3.12-slim-trixie
ARG BUILD_VERSION
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 APP_VERSION=${BUILD_VERSION}
WORKDIR /app
COPY requirements.txt .
RUN pip install --require-hashes --no-cache-dir --only-binary=:all: -r requirements.txt
COPY server/ ./server/
COPY static/ ./static/
CMD ["python", "-m", "server"]
