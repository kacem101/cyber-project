FROM python:3.12-slim

WORKDIR /app
COPY responder.py /app/responder.py
COPY enforcement.py /app/enforcement.py

RUN useradd --create-home --uid 10001 socapp || true
USER 10001
ENV PYTHONUNBUFFERED=1

CMD ["python", "/app/responder.py"]
