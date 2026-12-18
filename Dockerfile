FROM rust:1-slim AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
COPY data ./data
RUN cargo build --release

FROM debian:bookworm-slim
RUN useradd -r -u 10001 forgectm && mkdir -p /data && chown forgectm /data
COPY --from=build /src/target/release/forgectm /usr/local/bin/forgectm
USER forgectm
VOLUME /data
EXPOSE 8640
ENTRYPOINT ["forgectm", "serve", "--data-dir", "/data"]
# API-only: docker run ... forgectm serve --no-ui --data-dir /data --bind 0.0.0.0
# NOTE: Dockerfile not build-verified in M1/M2 (no Docker in build env) — labelled honestly.
