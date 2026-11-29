# Reproducible build of the OblivTEE server image for Confidential Space.
#
# Both base images are pinned by digest, the toolchain comes from the build image, dependencies are locked, and
# paths and timestamps are normalised, so two builds of the same commit produce the same image digest
# (scripts/check-reproducible.sh checks this). The digest is what the attestation token names and what the client's
# policy accepts.
FROM rust:1.100-slim-bookworm@sha256:bb875b0f8ce726053e259034848c471840e96bfe591fd52556178ae9a05e6126 AS build
ARG SOURCE_DATE_EPOCH=0
ENV CARGO_INCREMENTAL=0 \
    CARGO_HOME=/cargo \
    RUSTFLAGS="--remap-path-prefix=/src=/build --remap-path-prefix=/cargo=/cargo -C codegen-units=1 -C strip=symbols"
WORKDIR /src
COPY Cargo.toml Cargo.lock clippy.toml ./
COPY crates crates
RUN cargo build --release --locked -p server --bin oblivtee-server

FROM gcr.io/distroless/cc-debian12:nonroot@sha256:9dac0a79194e45a7da0158a9c6da57b217585af0786db3845d1f0ec1a0dd182f
COPY --from=build /src/target/release/oblivtee-server /oblivtee-server
# Confidential Space launch policy: the operator may not change the command or environment, and logs go to Cloud
# Logging so a session can be debugged without the debug image.
LABEL "tee.launch_policy.allow_cmd_override"="false" \
      "tee.launch_policy.allow_env_override"="" \
      "tee.launch_policy.log_redirect"="always"
EXPOSE 8080
ENTRYPOINT ["/oblivtee-server", "--attester", "confidential-space", "--listen", "0.0.0.0:8080"]
