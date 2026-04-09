# htpasswd Generator

Tiny Go service for generating Apache-compatible `.htpasswd` entries in the canonical `username:hash` format.

## What it does

- Serves a server-rendered HTML form for interactive use.
- Serves JSON API routes from the same process under `/api/v1/*`.
- Supports `bcrypt`, `APR1`, `{SHA}`, `SHA-256 crypt`, and `SHA-512 crypt`.
- Defaults to `bcrypt` with Apache-compatible cost bounds of `4` to `17`.
- Keeps passwords out of logs and responses, applies request body limits, and uses a hashing concurrency guard.

## Project layout

- `cmd/htpasswdgen`: unified server entrypoint
- `internal/htpasswd`: hash generation and validation logic
- `internal/web`: HTTP handlers, templates, static assets, and middleware for the HTML app
- `internal/api`: API handlers, CORS, and config for the unified server

## Configuration

Configuration can come from exported environment variables or a repo-local `.env` file in the current working directory. Exported environment variables take precedence over `.env`.

Supported settings:

- `LISTEN_ADDR` default `:8080`
- `MAX_BODY_BYTES` default `32768`
- `BCRYPT_COST` default `10`
- `SHA2_ROUNDS` default `5000`
- `RATE_RPS` default `1` for the HTML app only
- `RATE_BURST` default `3` for the HTML app only
- `HASH_CONCURRENCY` default `2`
- `COOKIE_SECURE` default `true` for the HTML app only
- `ALLOWED_ORIGINS` default empty for `/api/v1/*`; use a comma-separated list with schemes, for example `https://trevorblackman.dev,http://localhost:8080`
- `LOG_LEVEL` default `INFO` for the unified server logger

## Versioning

Project releases follow SemVer and use annotated Git tags as the source of truth.

- Tag format: `vMAJOR.MINOR.PATCH`
- Optional SemVer prerelease and build suffixes are allowed when needed.
- The public API stays on `/api/v1/htpasswd` for patch and minor releases.
- A breaking API change should introduce a new route namespace such as `/api/v2/...` and bump the major version at the same time.
- The current released version is `v1.0.0`.
- Version history and unreleased work are tracked in `CHANGELOG.md`.

## Release process

Use `CHANGELOG.md` to decide the next version number before creating a release:

1. Add every user-visible change to the `Unreleased` section in `CHANGELOG.md` as you work.
2. Choose the next version with SemVer rules.
3. When releasing, rename `Unreleased` entries into a dated section such as `## [v1.0.1] - 2026-04-09` and create a fresh empty `Unreleased` section above it.
4. Create an annotated Git tag for that version.
5. Build and publish artifacts using the same tag value.

SemVer guidance for the next version:

- Use a patch release such as `v1.0.1` for backward-compatible fixes, docs-only changes that ship with a release, or small internal improvements with no API break.
- Use a minor release such as `v1.1.0` for backward-compatible features.
- Use a major release such as `v2.0.0` for breaking API or behavior changes.

Typical release flow:

```bash
# 1. Update CHANGELOG.md and commit the release notes.

# 2. Create the annotated release tag.
git tag -a v1.0.1 -m "Release v1.0.1"

# 3. Capture build metadata from the tag.
VERSION=$(git describe --tags --exact-match --match 'v[0-9]*')
COMMIT=$(git rev-parse --short=12 HEAD)
BUILD_TIME=$(git show -s --format=%cI HEAD)

# 4. Build the release image.
docker build \
  --build-arg VERSION="${VERSION}" \
  --build-arg COMMIT="${COMMIT}" \
  --build-arg BUILD_TIME="${BUILD_TIME}" \
  -t htpasswd-generator:${VERSION} .
```

For local untagged builds, the fallback version defaults are defined in `internal/buildinfo/buildinfo.go` and `Dockerfile`. Those defaults should be updated when the repo's baseline version advances.

## Local development

Run the unified server from WSL2:

```bash
wsl -u trevor -- bash -lc 'cd /mnt/c/Users/Trevor/Projects/htpasswd-generator && go run ./cmd/htpasswdgen'
```

Then visit `http://localhost:8080`.

Routes exposed by the server:

- `GET /`
- `POST /`
- `GET /static/*`
- `GET /api/v1/healthz`
- `POST /api/v1/htpasswd`
- `OPTIONS /api/v1/htpasswd`

Supported request content types for `POST /api/v1/htpasswd`:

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
curl -i http://localhost:8080/api/v1/htpasswd \
  -H "Content-Type: application/json" \
  -d '{"username":"alice","password":"secret","algorithm":"bcrypt","bcrypt_cost":10}'
```

```js
const response = await fetch("http://localhost:8080/api/v1/htpasswd", {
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
curl -i http://localhost:8080/api/v1/htpasswd \
  -H "Content-Type: application/x-www-form-urlencoded" \
  --data 'username=alice&password=secret&algorithm=apr1'
```

```js
const body = new URLSearchParams({
  username: "alice",
  password: "secret",
  algorithm: "apr1",
});

const response = await fetch("http://localhost:8080/api/v1/htpasswd", {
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
curl -i http://localhost:8080/api/v1/htpasswd \
  -F 'username=alice' \
  -F 'password=secret' \
  -F 'algorithm=apr1'
```

```js
const body = new FormData();
body.append("username", "alice");
body.append("password", "secret");
body.append("algorithm", "apr1");

const response = await fetch("http://localhost:8080/api/v1/htpasswd", {
  method: "POST",
  body,
});

const data = await response.json();
```

Health response:

```json
{
  "status": "ok",
  "version": "v1.0.0"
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

Local untagged builds can use the defaults from `internal/buildinfo` or pass a prerelease value such as `v1.0.0+$(git rev-parse --short=12 HEAD)`.

Build the unified server binary with embedded metadata:

```bash
go build -trimpath -ldflags="-s -w -X htpasswd-generator/internal/buildinfo.Version=${VERSION} -X htpasswd-generator/internal/buildinfo.Commit=${COMMIT} -X htpasswd-generator/internal/buildinfo.BuildTime=${BUILD_TIME}" -o ./dist/htpasswdgen ./cmd/htpasswdgen
```

## Container

Build the unified server image:

> Note: Use the command `wsl -u trevor` to enter Ubuntu before building images.

```bash
VERSION="${VERSION:-v1.0.0}"
COMMIT="${COMMIT:-unknown}"
BUILD_TIME="${BUILD_TIME:-unknown}"

docker build \
  --build-arg VERSION="${VERSION}" \
  --build-arg COMMIT="${COMMIT}" \
  --build-arg BUILD_TIME="${BUILD_TIME}" \
  -t "htpasswd-generator:${VERSION}" .
```

Push the image to an authenticated registry:

> Use the registry host in Docker commands, not the full `https://` URL.

Example using `docker-registry.eclypses.com` from WSL2 or another Bash shell:

```bash
REGISTRY="docker-registry.eclypses.com"
IMAGE="htpasswd-generator"
VERSION="${VERSION:-v1.0.0}"

echo "YOUR_PASSWORD" | docker login "${REGISTRY}" \
  --username "YOUR_USERNAME" \
  --password-stdin

docker tag "${IMAGE}:${VERSION}" "${REGISTRY}/${IMAGE}:${VERSION}"
docker push "${REGISTRY}/${IMAGE}:${VERSION}"
```

If the registry requires a namespace or project path, include it in the destination tag:

```bash
REGISTRY="docker-registry.eclypses.com"
NAMESPACE="team-or-project"
IMAGE="htpasswd-generator"
VERSION="${VERSION:-v1.0.0}"

docker tag "${IMAGE}:${VERSION}" "${REGISTRY}/${NAMESPACE}/${IMAGE}:${VERSION}"
docker push "${REGISTRY}/${NAMESPACE}/${IMAGE}:${VERSION}"
```

Example using PowerShell:

```powershell
$Registry = "docker-registry.eclypses.com"
$Image = "htpasswd-generator"
$Version = if ($env:VERSION) { $env:VERSION } else { "v1.0.0" }

docker login $Registry --username YOUR_USERNAME
docker tag "${Image}:${Version}" "${Registry}/${Image}:${Version}"
docker push "${Registry}/${Image}:${Version}"
```

Notes:

- Replace `YOUR_USERNAME` with the registry username.
- Prefer `docker login --password-stdin` in scripts or CI so the password is not exposed in shell history.
- If `docker push` fails with an x509 or certificate error, the registry may be using a private CA that must be trusted by the Docker daemon on your machine.
