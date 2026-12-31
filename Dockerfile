# syntax=docker/dockerfile:1

FROM golang:1.24-alpine AS builder
WORKDIR /src
COPY go.mod ./
COPY cmd ./cmd
COPY internal ./internal

RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/legacy-ui-portal ./cmd/legacy-ui-portal \
 && CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/qsb-home-control ./cmd/qsb-home-control \
 && CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/qsb-proxy ./cmd/qsb-proxy \
 && CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/qsb-audit-verify ./cmd/qsb-audit-verify \
 && CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/qsb-demo-probe ./cmd/qsb-demo-probe

FROM scratch AS legacy-ui-portal
COPY --from=builder /out/legacy-ui-portal /legacy-ui-portal
EXPOSE 9001
ENTRYPOINT ["/legacy-ui-portal"]

FROM scratch AS qsb-home-control
COPY --from=builder /out/qsb-home-control /qsb-home-control
EXPOSE 8444
ENTRYPOINT ["/qsb-home-control"]

FROM scratch AS qsb-proxy
COPY --from=builder /out/qsb-proxy /qsb-proxy
EXPOSE 8443
ENTRYPOINT ["/qsb-proxy"]

FROM scratch AS qsb-tools
COPY --from=builder /out/qsb-audit-verify /qsb-audit-verify
COPY --from=builder /out/qsb-demo-probe /qsb-demo-probe
ENTRYPOINT ["/qsb-audit-verify"]
