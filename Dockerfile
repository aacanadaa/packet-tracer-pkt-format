FROM rust:1-slim-bookworm AS native-builder

RUN apt-get update \
    && apt-get install -y --no-install-recommends python3 python3-pip \
    && rm -rf /var/lib/apt/lists/* \
    && pip install --no-cache-dir --break-system-packages "maturin>=1.5,<2.0"

WORKDIR /build/native/pkt_core_native
COPY native/pkt_core_native ./

RUN maturin build --release --out /wheels

FROM python:3.12-slim-bookworm

LABEL org.opencontainers.image.source="https://github.com/aacanadaa/packet-tracer-pkt-format"
LABEL org.opencontainers.image.description="Read, write, generate, and auto-grade Cisco Packet Tracer .pkt/.pka files offline"
LABEL org.opencontainers.image.licenses="GPL-3.0-or-later"

WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
COPY --from=native-builder /wheels /tmp/wheels

RUN pip install --no-cache-dir . /tmp/wheels/*.whl \
    && pkt --version \
    && python3 -c "from pkt_core.crypto.ciphers import rust_available; assert rust_available(), 'pkt_core_native failed to load'" \
    && rm -rf /app /tmp/wheels \
    && useradd --create-home --uid 10001 --shell /usr/sbin/nologin pkt \
    && mkdir -p /work \
    && chown pkt:pkt /work

USER pkt
WORKDIR /work
ENTRYPOINT ["pkt"]
CMD ["--help"]
