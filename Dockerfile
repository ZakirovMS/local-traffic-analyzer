FROM golang:1.27.4-alpine@sha256:0a5f7fe796599ff487605987432e7619ae45beeb2fba4c2ce0b907879932aebf AS builder

ARG TARGETOS
ARG TARGETARCH
ARG SERVICE

RUN set -eux; \
    if [ "$SERVICE" = "lta-capture" ]; then \
        apk add --no-cache build-base libpcap-dev; \
    elif [ "$SERVICE" = "lta-analyzer" ]; then \
        apk add --no-cache build-base; \
    fi

WORKDIR /app

COPY go.mod go.sum ./
RUN go mod download

COPY . .

RUN set -eu; \
    if [ -z "$SERVICE" ]; then \
        echo "SERVICE build argument is required" >&2; \
        exit 1; \
    fi; \
    CGO_ENABLED=0; \
    if [ "$SERVICE" = "lta-capture" ] || [ "$SERVICE" = "lta-analyzer" ]; then \
        CGO_ENABLED=1; \
    fi; \
    CGO_ENABLED="$CGO_ENABLED" GOOS="$TARGETOS" GOARCH="$TARGETARCH" \
    go build -trimpath -ldflags="-s -w" \
    -o /app/main ./cmd/${SERVICE}

FROM alpine:3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf

ARG SERVICE

RUN set -eux; \
    apk add --no-cache ca-certificates tzdata; \
    if [ "$SERVICE" = "lta-capture" ]; then \
        apk add --no-cache libpcap; \
    elif [ "$SERVICE" = "lta-analyzer" ]; then \
        apk add --no-cache libstdc++; \
    fi

RUN addgroup -S appgroup && adduser -S appuser -G appgroup

WORKDIR /app

COPY --chown=appuser:appgroup --from=builder /app/main .

USER appuser
CMD ["./main"]
