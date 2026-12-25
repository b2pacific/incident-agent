FROM golang:1.27-alpine AS build
WORKDIR /src
COPY go.mod ./
COPY deploy/demo/shop ./deploy/demo/shop
RUN CGO_ENABLED=0 go build -o /shop ./deploy/demo/shop

FROM alpine:3.24
COPY --from=build /shop /shop
USER 65534
ENTRYPOINT ["/shop"]
