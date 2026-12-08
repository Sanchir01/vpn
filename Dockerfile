FROM golang:1.26-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
# Локальные форки xray-core и reality должны существовать до go mod download:
# replace-директивы ссылаются на них, и production-сборка обязана их использовать.
COPY third_party ./third_party
RUN go mod download
COPY . .
# Строгая PQ-сборка Xray из локальных replace-форков (fp=pq).
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o /out/xray-pq-strict github.com/xtls/xray-core/main \
 && CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o /out/main ./cmd/main

FROM alpine:3.22
# ip и iptables нужны internal/netsetup для TUN и NAT.
RUN apk add --no-cache iproute2 iptables ca-certificates
WORKDIR /app
COPY --from=build /out/main /out/xray-pq-strict ./
ENV XRAY_BIN=/app/xray-pq-strict \
    XRAY_CONFIG_PATH=/app/xray-data/config.json
ENTRYPOINT ["/app/main"]
