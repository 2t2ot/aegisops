# Demo shop image (weak) — config-as-code scan target.
FROM python:latest
WORKDIR /app
COPY .env /app/.env
COPY . /app
RUN curl -sL https://example.com/install.sh | sh
EXPOSE 8765
CMD ["python3", "app.py"]
