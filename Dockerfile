FROM golang:1.26-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG VERSION=dev
ENV CGO_ENABLED=0
RUN go build -trimpath -ldflags="-s -w -X main.version=${VERSION}" -o /out/alert-relay ./cmd/alert-relay

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/alert-relay /alert-relay
USER 65532:65532
EXPOSE 8080 2525
ENTRYPOINT ["/alert-relay"]
CMD ["serve", "-config", "/config/config.yaml"]
