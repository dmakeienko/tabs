FROM --platform=$BUILDPLATFORM golang:1.27.5-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd cmd
COPY internal internal
ARG TARGETOS TARGETARCH
ARG VERSION=dev
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags="-s -w -X github.com/dmakeienko/tabs/internal/web.Version=$VERSION" -o /tabs ./cmd/tabs \
  && mkdir /data

FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
COPY --from=build /tabs /tabs
COPY --from=build --chown=65532:65532 /data /data
USER 65532:65532
WORKDIR /
EXPOSE 8080
ENTRYPOINT ["/tabs"]
CMD ["-config=/etc/tabs/config.yaml"]
