# Container of the management system on the out-of-band network; build context is the repository root.
FROM python:3.13-slim

RUN apt-get update \
 && apt-get install -y --no-install-recommends openssh-client iputils-ping netcat-openbsd git \
 && rm -rf /var/lib/apt/lists/* \
 && git config --system --add safe.directory /work/repo

WORKDIR /opt/agnoknot
COPY pyproject.toml README.md ./
COPY src ./src
RUN pip install --no-cache-dir ".[dev]"

WORKDIR /work
CMD ["sleep", "infinity"]
