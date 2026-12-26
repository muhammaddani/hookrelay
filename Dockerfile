FROM golang:1.27-alpine AS builder
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/hookrelay ./cmd/hookrelay

FROM alpine:3.21
# A new volume mounted at /data takes its ownership from this directory.
RUN adduser -D -u 10001 hookrelay && install -d -o hookrelay -g hookrelay /data
WORKDIR /app
COPY --from=builder /out/hookrelay /usr/local/bin/hookrelay
USER hookrelay
EXPOSE 8090
ENTRYPOINT ["hookrelay"]
CMD ["--listen", "0.0.0.0:8090", "--db", "/data/hookrelay.db", "--workers", "16"]
