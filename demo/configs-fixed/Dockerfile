# Demo shop image (hardened) — config-as-code scan target.
FROM python:3.12.4-slim
WORKDIR /app
COPY app.py /app/app.py
RUN useradd --system appuser
USER appuser
EXPOSE 8765
CMD ["python3", "app.py"]
