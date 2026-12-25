FROM golang:1.27-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
ARG VERSION=dev
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=$VERSION" -o /incident-agent ./cmd/incident-agent

FROM alpine:3.24
# git reads the watched repositories.
RUN apk add --no-cache git ca-certificates && adduser -D -u 10001 agent && mkdir /data && chown agent /data
COPY --from=build /incident-agent /usr/local/bin/incident-agent
USER agent
WORKDIR /data
ENTRYPOINT ["incident-agent"]
