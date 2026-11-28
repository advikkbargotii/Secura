# Runs the whole demo inside Linux, so file-open alerts (inotify) work on a Mac too.
# Build from the repo root:
#   docker build -f examples/vulnerable-agent/Dockerfile -t secura-demo .
#   docker run --rm secura-demo
FROM python:3.12-slim
WORKDIR /secura
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
RUN pip install --no-cache-dir .
COPY examples/vulnerable-agent /demo
CMD ["bash", "/demo/run_demo.sh"]
