# syntax=docker/dockerfile:1.29

FROM --platform=$BUILDPLATFORM golang:1.27 AS build
WORKDIR /src
ARG TARGETOS
ARG TARGETARCH
ARG VERSION=dev

COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download

COPY . .
RUN --mount=type=cache,target=/root/.cache/go-build \
    --mount=type=cache,target=/go/pkg/mod \
    CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
    go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" \
      -o /out/heimdall ./cmd/operator && \
    CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
    go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" \
      -o /out/heimdall-ui ./cmd/ui

FROM gcr.io/distroless/static:nonroot
WORKDIR /
COPY --from=build /out/heimdall /heimdall
# The operator UI (deployed separately by the chart with command /heimdall-ui).
COPY --from=build /out/heimdall-ui /heimdall-ui
USER 65532:65532
ENTRYPOINT ["/heimdall"]
