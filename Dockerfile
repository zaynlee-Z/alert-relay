FROM --platform=$BUILDPLATFORM golang:1.26-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG TARGETOS=linux
ARG TARGETARCH
ARG VERSION=dev
ARG COMMIT=unknown
ENV CGO_ENABLED=0
RUN mkdir -m 0700 /data && chown 65532:65532 /data && GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -trimpath -ldflags="-s -w -X main.version=${VERSION} -X main.commit=${COMMIT}" -o /out/alert-relay ./cmd/alert-relay

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/alert-relay /alert-relay
COPY --from=build --chown=65532:65532 /data /data
USER 65532:65532
EXPOSE 8080 2525
ENTRYPOINT ["/alert-relay"]
CMD ["serve"]
