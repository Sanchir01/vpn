FROM golang:1.26-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
# Xray собирается из той же версии xray-core, что в go.mod, чтобы gRPC API совпадал.
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o /out/xray github.com/xtls/xray-core/main \
 && CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o /out/main ./cmd/main

FROM alpine:3.22
# ip и iptables нужны internal/netsetup для TUN и NAT.
RUN apk add --no-cache iproute2 iptables ca-certificates
WORKDIR /app
COPY --from=build /out/main /out/xray ./
ENV XRAY_BIN=/app/xray \
    XRAY_CONFIG_PATH=/app/xray-data/config.json
ENTRYPOINT ["/app/main"]
