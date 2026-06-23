# Diagnostic image for docker/for-mac#7004.
# Build from the repo root:  docker build -t flockdiag -f diagnostics/Dockerfile .
FROM ubuntu:24.04

RUN apt-get update \
  && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      gcc libc6-dev \
  && apt-get clean && rm -rf /var/lib/apt/lists/*

RUN mkdir -p /var/shared
WORKDIR /devel
COPY diagnostics/flock_diag.c /devel/flock_diag.c
RUN gcc -O0 -g -pthread -std=gnu11 -o /usr/local/bin/flock_diag /devel/flock_diag.c

ENTRYPOINT ["/usr/local/bin/flock_diag"]
