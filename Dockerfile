# The adhunt detection tool (not the lab): reads log files and reports findings. Runs as an unprivileged user with
# a read-only root filesystem; mount the logs read-only. Usage:
#   docker run --rm -v "$PWD/logs:/logs:ro" adhunt hunt /logs
FROM python:3.14-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 MPLCONFIGDIR=/tmp/matplotlib
WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
RUN pip install ".[measure]" \
    && useradd --system --no-create-home --uid 10001 adhunt
USER 10001
WORKDIR /work
ENTRYPOINT ["adhunt"]
CMD ["--help"]
