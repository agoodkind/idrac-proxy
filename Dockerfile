FROM golang:1.27 AS builder
WORKDIR /src
COPY go.mod ./
COPY cmd ./cmd
COPY internal ./internal
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/idrac-proxy ./cmd/idrac-proxy

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=builder /out/idrac-proxy /usr/local/bin/idrac-proxy
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/idrac-proxy"]
