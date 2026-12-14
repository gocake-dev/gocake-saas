# syntax=docker/dockerfile:1

FROM golang:1.27 AS builder

WORKDIR /src

COPY go.mod go.sum* ./
RUN go mod download

COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/cake ./cmd/cake
# Templates (templates/, plugins/*/templates/) and static assets (webroot/) are
# embedded via //go:embed. Only /app/tmp is pre-created for optional SQLite use.
RUN mkdir -p /out/tmp

FROM gcr.io/distroless/static-debian12:nonroot

WORKDIR /app
COPY --from=builder --chown=nonroot:nonroot /out/cake /app/cake
COPY --from=builder --chown=nonroot:nonroot /out/tmp /app/tmp

ENV PORT=8080
ENV DEBUG=false

EXPOSE 8080
USER nonroot:nonroot

ENTRYPOINT ["/app/cake"]
CMD ["server", "-H", "0.0.0.0", "-p", "8080"]
