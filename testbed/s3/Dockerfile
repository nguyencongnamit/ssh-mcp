# S3-compatible evidence bucket for the test bed and CI. MinIO no longer
# publishes community images, so build the server and client from source
# at pinned release commits (AGPL-3.0; used here only as a test fixture).
FROM golang:1.24-bookworm AS build
ENV CGO_ENABLED=0 GOFLAGS=-trimpath
# RELEASE.2025-09-07T16-13-09Z and mc RELEASE.2025-08-13T08-35-41Z
RUN go install github.com/minio/minio@07c3a429bfed433e49018cb0f78a52145d4bedeb \
 && go install github.com/minio/mc@7394ce0dd2a80935aded936b09fa12cbb3cb8096

FROM debian:bookworm-slim
COPY --from=build /go/bin/minio /go/bin/mc /usr/local/bin/
RUN useradd --system --create-home minio && mkdir /data && chown minio /data
USER minio
ENTRYPOINT ["minio"]
