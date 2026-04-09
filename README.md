# htpasswd Generator

Tiny Go service for generating Apache-compatible `.htpasswd` entries in the canonical `username:hash` format.

## What it does

- Existing app: server-rendered HTML form for interactive use.
- New app: API-only endpoint for local use or AWS Lambda deployment.
- Supports `bcrypt`, `APR1`, `{SHA}`, `SHA-256 crypt`, and `SHA-512 crypt`.
- Defaults to `bcrypt` with Apache-compatible cost bounds of `4` to `17`.
- Keeps passwords out of logs and responses, applies request body limits, and uses a hashing concurrency guard.

## Project layout

- `cmd/htpasswdgen`: HTML app entrypoint
- `cmd/htpasswdapi`: API entrypoint for local server or AWS Lambda
- `internal/htpasswd`: hash generation and validation logic
- `internal/web`: HTTP handlers, templates, static assets, middleware for the HTML app
- `internal/api`: JSON API handlers, CORS, config, and Lambda adapter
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
- `ALLOWED_ORIGINS` default empty for the API app; use a comma-separated list with schemes, for example `https://trevorblackman.dev,http://localhost:8080`
- `LOG_LEVEL` default `INFO` for the API app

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

### API app

Run the API locally:

```bash
go run ./cmd/htpasswdapi
```

Endpoints:

- `GET /healthz`
- `POST /v1/htpasswd`

Example JSON request:

```bash
curl -i http://localhost:8080/v1/htpasswd \
  -H "Content-Type: application/json" \
  -d '{"username":"alice","password":"secret","algorithm":"bcrypt","bcrypt_cost":10}'
```

Example form request:

```bash
curl -i http://localhost:8080/v1/htpasswd \
  -H "Content-Type: application/x-www-form-urlencoded" \
  --data 'username=alice&password=secret&algorithm=apr1'
```

Example response:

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

## Container

Build the existing HTML app image:

```bash
docker build -t htpasswd-generator .
```
