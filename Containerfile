# lsdp-static's image: the program compiled on Rust's Alpine image (musl, so linked statically), its tests run first,
# then copied into an empty image with nothing else. Built and published by .github/workflows/image.yml.
FROM docker.io/library/rust:alpine AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src src
RUN cargo test --locked && cargo build --release --locked

FROM scratch
LABEL org.opencontainers.image.source="https://github.com/eKristensen/lsdp-static"
LABEL org.opencontainers.image.description="A static LSDP responder for Bluesound players"
COPY --from=build /src/target/release/lsdp-static /lsdp-static
ENTRYPOINT ["/lsdp-static", "/config/lsdp-static.conf"]
