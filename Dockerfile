FROM --platform=$TARGETPLATFORM golang:1.27.4-bookworm@sha256:ce59b41415e2524ae99926fe1f37ce48ba8c194dcbd2a56a65436cdcefa2bd34 AS builder

ARG TARGETOS
ARG TARGETARCH
ARG SERVICE
ARG ONNX_RUNTIME_VERSION=1.31.0

RUN set -eux; \
    if [ "$SERVICE" = "lta-capture" ]; then \
    apt-get update; \
    apt-get install -y --no-install-recommends build-essential libpcap-dev; \
    elif [ "$SERVICE" = "lta-analyzer" ]; then \
    apt-get update; \
    apt-get install -y --no-install-recommends build-essential ca-certificates curl tar; \
    fi; \
    rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY go.mod go.sum ./
RUN go mod download

COPY . .

RUN set -eux; \
    mkdir -p /opt/onnxruntime/lib; \
    if [ "$SERVICE" = "lta-analyzer" ]; then \
    case "$TARGETARCH" in \
    amd64) ORT_ARCH="x64" ;; \
    arm64) ORT_ARCH="aarch64" ;; \
    *) echo "Unsupported architecture: $TARGETARCH" >&2; exit 1 ;; \
    esac; \
    ARCHIVE="onnxruntime-linux-${ORT_ARCH}-${ONNX_RUNTIME_VERSION}.tgz"; \
    curl -fsSL --retry 3 \
    "https://github.com/microsoft/onnxruntime/releases/download/v${ONNX_RUNTIME_VERSION}/${ARCHIVE}" \
    -o /tmp/onnxruntime.tgz; \
    tar -xzf /tmp/onnxruntime.tgz -C /tmp; \
    cp -a "/tmp/onnxruntime-linux-${ORT_ARCH}-${ONNX_RUNTIME_VERSION}/lib/." \
    /opt/onnxruntime/lib/; \
    test -f /opt/onnxruntime/lib/libonnxruntime.so; \
    rm -rf /tmp/onnxruntime*; \
    fi

RUN set -eu; \
    case "$SERVICE" in \
    lta-api|lta-analyzer|lta-capture) ;; \
    *) echo "Unsupported SERVICE: $SERVICE" >&2; exit 1 ;; \
    esac; \
    CGO_ENABLED=0; \
    if [ "$SERVICE" = "lta-capture" ] || [ "$SERVICE" = "lta-analyzer" ]; then \
    CGO_ENABLED=1; \
    fi; \
    CGO_ENABLED="$CGO_ENABLED" GOOS="$TARGETOS" GOARCH="$TARGETARCH" \
    go build -trimpath -ldflags="-s -w" \
    -o /app/main ./cmd/${SERVICE}


FROM debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e

ARG SERVICE

RUN set -eux; \
    apt-get update; \
    apt-get install -y --no-install-recommends ca-certificates tzdata; \
    if [ "$SERVICE" = "lta-capture" ]; then \
        apt-get install -y --no-install-recommends libpcap0.8; \
    elif [ "$SERVICE" = "lta-analyzer" ]; then \
        apt-get install -y --no-install-recommends libstdc++6 libgomp1 netcat-openbsd; \
    elif [ "$SERVICE" = "lta-api" ]; then \
        apt-get install -y --no-install-recommends curl; \
    fi; \
    rm -rf /var/lib/apt/lists/*

RUN groupadd --system appgroup \
    && useradd --system --gid appgroup --create-home appuser

WORKDIR /app

COPY --chown=appuser:appgroup --from=builder /app/main .
COPY --from=builder /opt/onnxruntime/lib/ /usr/local/lib/

RUN ldconfig

USER appuser

CMD ["./main"]
