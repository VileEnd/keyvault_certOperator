# Build the manager binary.
#
# The one place that says which Go is used: CI reads it from this line, so the
# tests run with the version the release is built with. Dependabot moves it.
FROM --platform=$BUILDPLATFORM golang:1.27.5@sha256:3e9fdd830830e9c6005d172aefd8a14aa1fd193c9975c6cb244b7810173f6d1a AS builder
ARG TARGETOS
ARG TARGETARCH

WORKDIR /workspace

# Copy the module files first so dependency download is cached independently of
# source changes.
COPY go.mod go.mod
COPY go.sum go.sum
RUN go mod download

COPY cmd/ cmd/
COPY api/ api/
COPY internal/ internal/

# CGO is disabled so the binary is fully static and runs on distroless.
RUN CGO_ENABLED=0 GOOS=${TARGETOS:-linux} GOARCH=${TARGETARCH} \
    go build -trimpath -ldflags="-s -w" -a -o manager ./cmd/manager

# distroless/static:nonroot has no shell and no package manager, which keeps the
# attack surface of a process that handles TLS private keys as small as possible.
# Pinned by digest so a rebuild of the same commit yields the same image;
# Dependabot moves the digest.
FROM gcr.io/distroless/static:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5
WORKDIR /
COPY --from=builder /workspace/manager .
USER 65532:65532

ENTRYPOINT ["/manager"]
