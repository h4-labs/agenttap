FROM golang:1.24-alpine AS builder
WORKDIR /src
COPY go.mod ./
COPY . .
ARG VERSION=dev
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -X main.version=${VERSION}" -o /out/agenttap ./cmd/agenttap

FROM scratch
COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=builder /out/agenttap /agenttap
USER 65532:65532
ENTRYPOINT ["/agenttap"]
