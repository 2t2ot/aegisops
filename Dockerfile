FROM python:3.12-slim
WORKDIR /app
COPY aegisops/ aegisops/
COPY demo/ demo/
COPY README.md LICENSE ./
ENTRYPOINT ["python3", "-m", "aegisops.agent"]
CMD ["--help"]
