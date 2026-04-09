# htpasswd Generator

Tiny Go service for generating Apache-compatible `.htpasswd` entries in the canonical `username:hash` format.

## What it does

- Existing app: server-rendered HTML form for interactive use, now with the API routes available on the same server.
- New app: API-only endpoint for local use or AWS Lambda deployment.
- Supports `bcrypt`, `APR1`, `{SHA}`, `SHA-256 crypt`, and `SHA-512 crypt`.
- Defaults to `bcrypt` with Apache-compatible cost bounds of `4` to `17`.
- Keeps passwords out of logs and responses, applies request body limits, and uses a hashing concurrency guard.

## Project layout

- `cmd/htpasswdgen`: HTML app entrypoint
- `cmd/htpasswdapi`: API entrypoint for local server or AWS Lambda
- `internal/htpasswd`: hash generation and validation logic
- `internal/web`: HTTP handlers, templates, static assets, middleware for the HTML app
- `internal/api`: API handlers, CORS, config, and Lambda adapter
- `template.yaml`: AWS SAM template for Lambda + API Gateway HTTP API

## Configuration

Configuration can come from exported environment variables or a repo-local `.env` file in the current working directory. Exported environment variables take precedence over `.env`.

Supported settings:

- `LISTEN_ADDR` default `:8080`
- `MAX_BODY_BYTES` default `8192`
- `BCRYPT_COST` default `10`
- `SHA2_ROUNDS` default `5000`
- `RATE_RPS` default `1` for the HTML app only
- `RATE_BURST` default `3` for the HTML app only
- `HASH_CONCURRENCY` default `2`
- `COOKIE_SECURE` default `true` for the HTML app only
- `ALLOWED_ORIGINS` default empty for API routes, including when they are served from the normal HTML app; use a comma-separated list with schemes, for example `https://trevorblackman.dev,http://localhost:8080`
- `LOG_LEVEL` default `INFO` for the API app

## Versioning

Project releases follow SemVer and use annotated Git tags as the source of truth.

- Tag format: `vMAJOR.MINOR.PATCH`
- Optional SemVer prerelease and build suffixes are allowed when needed.
- The public API stays on `/v1/htpasswd` for patch and minor releases.
- A breaking API change should introduce a new route namespace such as `/v2/...` and bump the major version at the same time.

## Local development

The implementation follows the guide in `plan.md`, but local verification in this workspace was done with Go `1.25.5` because that is the installed toolchain. The Docker image is pinned to Go `1.26.2`.

Create a local `.env` from the example and adjust any defaults you want to override:

```bash
cp .env.example .env
```

### HTML app

Run the original server-rendered app from WSL2:

```bash
wsl -u trevor -- bash -lc 'cd /mnt/c/Users/Trevor/Projects/htpasswd-generator && go run ./cmd/htpasswdgen'
```

Then visit `http://localhost:8080`.

The normal server now exposes:

- `GET /`
- `GET /healthz`
- `POST /v1/htpasswd`
- `OPTIONS /v1/htpasswd`

### API app

Run the API-only server locally:

```bash
go run ./cmd/htpasswdapi
```

This remains useful for API-only local use and for keeping local behavior aligned with the AWS Lambda deployment.

Endpoints exposed by the API surface:

- `GET /healthz`
- `POST /v1/htpasswd`

Supported request content types for `POST /v1/htpasswd`:

- `application/json`
- `application/x-www-form-urlencoded`
- `multipart/form-data`

The endpoint accepts the same fields in all three formats:

- `username` required
- `password` required
- `algorithm` required
- `bcrypt_cost` optional, only used for `bcrypt`
- `sha2_rounds` optional, only used for `sha256c` and `sha512c`

For browser or frontend clients:

- Send `Content-Type: application/json` when posting a JSON body.
- Send `Content-Type: application/x-www-form-urlencoded` when posting `URLSearchParams`.
- Do not set `Content-Type` manually when posting `FormData`; the browser must add the multipart boundary.

Example JSON request:

```bash
curl -i http://localhost:8080/v1/htpasswd \
  -H "Content-Type: application/json" \
  -d '{"username":"alice","password":"secret","algorithm":"bcrypt","bcrypt_cost":10}'
```

```js
const response = await fetch("http://localhost:8080/v1/htpasswd", {
  method: "POST",
  headers: {
    "Content-Type": "application/json",
  },
  body: JSON.stringify({
    username: "alice",
    password: "secret",
    algorithm: "bcrypt",
    bcrypt_cost: 10,
  }),
});

const data = await response.json();
```

Example URL-encoded form request:

```bash
curl -i http://localhost:8080/v1/htpasswd \
  -H "Content-Type: application/x-www-form-urlencoded" \
  --data 'username=alice&password=secret&algorithm=apr1'
```

```js
const body = new URLSearchParams({
  username: "alice",
  password: "secret",
  algorithm: "apr1",
});

const response = await fetch("http://localhost:8080/v1/htpasswd", {
  method: "POST",
  headers: {
    "Content-Type": "application/x-www-form-urlencoded",
  },
  body,
});

const data = await response.json();
```

Example multipart `FormData` request:

```bash
curl -i http://localhost:8080/v1/htpasswd \
  -F 'username=alice' \
  -F 'password=secret' \
  -F 'algorithm=apr1'
```

```js
const body = new FormData();
body.append("username", "alice");
body.append("password", "secret");
body.append("algorithm", "apr1");

const response = await fetch("http://localhost:8080/v1/htpasswd", {
  method: "POST",
  body,
});

const data = await response.json();
```

Health response:

```json
{
  "status": "ok",
  "version": "v0.0.0-dev"
}
```

Generate response:

```json
{
  "line": "alice:$2a$10$...",
  "username": "alice",
  "algorithm": "bcrypt"
}
```

## AWS SAM deployment

The API app is deployable as an AWS Lambda behind API Gateway HTTP API with SAM CLI.

Build the serverless app:

```bash
sam build
```

Run it locally through SAM:

```bash
sam local start-api
```

Deploy it:

```bash
sam deploy --guided
```

The template provisions:

- one `AWS::Serverless::HttpApi`
- one `AWS::Serverless::Function`
- `POST /v1/htpasswd`
- `OPTIONS /v1/htpasswd`
- `GET /healthz`

Defaults in `template.yaml`:

- Lambda base image `public.ecr.aws/lambda/provided:al2023`
- architecture `arm64`
- memory `256`
- timeout `10`
- reserved concurrency `2`
- stage throttling rate `5`
- stage throttling burst `10`

## Verification

Run formatting and tests from WSL2:

```bash
wsl -u trevor -- bash -lc "cd /mnt/c/Users/Trevor/Projects/htpasswd-generator && gofmt -w ./cmd ./internal && go test ./..."
```

Or from PowerShell:

```powershell
gofmt -w ./cmd ./internal
go test ./...
```

## Release builds

For release builds, inject the SemVer tag and related metadata explicitly instead of relying on automatic VCS stamping.

Example release inputs:

```bash
VERSION=$(git describe --tags --exact-match --match 'v[0-9]*')
COMMIT=$(git rev-parse --short=12 HEAD)
BUILD_TIME=$(git show -s --format=%cI HEAD)
```

Local untagged builds can use the defaults from `internal/buildinfo` or pass a prerelease value such as `v0.0.0-dev+$(git rev-parse --short=12 HEAD)`.

Build the HTML app binary with embedded metadata:

```bash
go build -trimpath -ldflags="-s -w -X htpasswd-generator/internal/buildinfo.Version=${VERSION} -X htpasswd-generator/internal/buildinfo.Commit=${COMMIT} -X htpasswd-generator/internal/buildinfo.BuildTime=${BUILD_TIME}" -o ./dist/htpasswdgen ./cmd/htpasswdgen
```

Build the API app binary with embedded metadata:

```bash
go build -trimpath -ldflags="-s -w -X htpasswd-generator/internal/buildinfo.Version=${VERSION} -X htpasswd-generator/internal/buildinfo.Commit=${COMMIT} -X htpasswd-generator/internal/buildinfo.BuildTime=${BUILD_TIME}" -o ./dist/htpasswdapi ./cmd/htpasswdapi
```

## Container

Build the existing HTML app image:

```bash
docker build \
  --build-arg VERSION="${VERSION:-v0.0.0-dev}" \
  --build-arg COMMIT="${COMMIT:-unknown}" \
  --build-arg BUILD_TIME="${BUILD_TIME:-unknown}" \
  -t htpasswd-generator:${VERSION:-dev} .
```

Build the API image:

```bash
docker build \
  --build-arg VERSION="${VERSION:-v0.0.0-dev}" \
  --build-arg COMMIT="${COMMIT:-unknown}" \
  --build-arg BUILD_TIME="${BUILD_TIME:-unknown}" \
  -f Dockerfile.api \
  -t htpasswd-generator-api:${VERSION:-dev} .
```
