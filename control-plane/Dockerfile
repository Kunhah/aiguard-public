FROM rust:1.88-bookworm AS build
WORKDIR /build
COPY Cargo.toml Cargo.lock ./
COPY src ./src
COPY migrations ./migrations
RUN cargo build --release --locked

FROM debian:bookworm-slim
RUN useradd --system --create-home --uid 10001 aiguard
COPY --from=build /build/target/release/aiguard-control-plane /usr/local/bin/aiguard-control-plane
USER 10001
EXPOSE 8088
ENTRYPOINT ["/usr/local/bin/aiguard-control-plane"]
