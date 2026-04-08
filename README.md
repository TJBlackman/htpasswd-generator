# htpasswd Generator

Tiny server-rendered Go service for generating Apache-compatible `.htpasswd` entries in the canonical `username:hash` format.

## What it does

- Renders a single HTML form and returns one generated `.htpasswd` line.
- Supports `bcrypt`, `APR1`, `{SHA}`, `SHA-256 crypt`, and `SHA-512 crypt`.
- Defaults to `bcrypt` with Apache-compatible cost bounds of `4` to `17`.
- Persists non-secret form state in the URL and browser local storage, disables caching on dynamic responses, and keeps passwords out of logs, rendered output, and browser persistence.
- Adds request body limits, rate limiting, hashing concurrency limits, CSRF tokens, and Go's built-in cross-origin protection.

## Project layout

- `cmd/htpasswdgen`: program entrypoint
- `internal/htpasswd`: hash generation and validation logic
- `internal/web`: HTTP handlers, templates, static assets, middleware

## Local development

The implementation follows the guide in `plan.md`, but local verification in this workspace was done with Go `1.25.5` because that is the installed toolchain. The Docker image is pinned to Go `1.26.2`.

Create a local `.env` from the example and adjust any defaults you want to override:

```bash
cp .env.example .env
```

Run the service from WSL2:

```bash
wsl -u trevor -- bash -lc 'cd /mnt/c/Users/Trevor/Projects/htpasswd-generator && go run ./cmd/htpasswdgen'
```

Then visit `http://localhost:8080`.

## Configuration

Configuration can come from either exported environment variables or a repo-local `.env` file in the current working directory. Exported environment variables take precedence over `.env`.

Supported settings:

- `LISTEN_ADDR` default `:8080`
- `MAX_BODY_BYTES` default `8192`
- `BCRYPT_COST` default `10`
- `SHA2_ROUNDS` default `5000`
- `RATE_RPS` default `1`
- `RATE_BURST` default `3`
- `HASH_CONCURRENCY` default `2`
- `COOKIE_SECURE` default `true`

## Verification

Run formatting and tests from WSL2:

```bash
wsl -u trevor -- bash -lc "cd /mnt/c/Users/Trevor/Projects/htpasswd-generator && gofmt -w ./cmd ./internal && go test ./..."
```

## Container

Build the image:

```bash
docker build -t htpasswd-generator .
```
