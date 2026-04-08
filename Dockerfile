# syntax=docker/dockerfile:1

FROM golang:1.26.2-alpine AS build
WORKDIR /src

RUN apk add --no-cache ca-certificates

COPY go.mod go.sum ./
RUN go mod download

COPY . ./
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/htpasswdgen ./cmd/htpasswdgen

FROM alpine:3.23
RUN apk add --no-cache ca-certificates && adduser -D -H -u 10001 appuser

USER 10001
WORKDIR /app

COPY --from=build /out/htpasswdgen /app/htpasswdgen

EXPOSE 8080

ENV LISTEN_ADDR=:8080
ENV MAX_BODY_BYTES=8192
ENV BCRYPT_COST=10
ENV SHA2_ROUNDS=5000
ENV RATE_RPS=1
ENV RATE_BURST=3
ENV HASH_CONCURRENCY=2
ENV COOKIE_SECURE=true

ENTRYPOINT ["/app/htpasswdgen"]
