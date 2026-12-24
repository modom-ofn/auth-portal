# ---- builder ----
# dhi.io/golang:1.27.5-alpine3.24-dev
FROM --platform=$BUILDPLATFORM dhi.io/golang:1.27.5-alpine3.24-dev@sha256:c3c20eb8f70bc906394deb642b3295566cd842be0808485f2a800c70dafce129 AS build
ARG TARGETOS
ARG TARGETARCH
ARG APP_VERSION=dev
WORKDIR /src

# Tools needed for fetching modules over HTTPS
RUN apk add --no-cache "busybox>=1.37.0-r27" && \
    apk add --no-cache ca-certificates git tzdata && update-ca-certificates

# 1) Prime module cache (copies go.mod/go.sum if present)
COPY go.mod go.sum ./
ENV GOPROXY=https://proxy.golang.org,direct \
    GOSUMDB=sum.golang.org
RUN go mod download

# 2) Copy sources and ensure sums are tidy (explicit paths avoid pulling unwanted files)
COPY *.go ./
COPY providers ./providers
COPY oauth ./oauth
COPY configstore ./configstore
COPY health ./health
COPY ldapsync ./ldapsync
COPY static ./static
COPY templates ./templates
RUN go mod tidy -compat=1.27

# 3) Build static binary (verbose, no VCS scan)
RUN mkdir -p /out && \
    CGO_ENABLED=0 GOOS="$TARGETOS" GOARCH="$TARGETARCH" \
    go build -v -x -buildvcs=false -trimpath \
    -ldflags="-s -w -X main.appVersion=v${APP_VERSION}" -o /out/auth-portal .

# ---- runtime ----
# dhi.io/alpine-base:3.24-alpine3.24
FROM dhi.io/alpine-base@sha256:d52e3f5c2588747569a9bc35eb90db50d06c72277f424a904ed7445e4ecacb7b
WORKDIR /app

COPY --from=build --chown=65532:65532 /out/auth-portal /app/auth-portal
COPY --from=build /usr/share/zoneinfo /usr/share/zoneinfo
COPY --chown=65532:65532 templates ./templates
COPY --chown=65532:65532 static ./static
COPY barcode-LICENSE.txt /app/licenses/barcode-LICENSE.txt

USER 65532:65532

EXPOSE 8080
ENTRYPOINT ["/app/auth-portal"]



