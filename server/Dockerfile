FROM golang:1.25-alpine AS build
WORKDIR /src
COPY go.mod ./
COPY *.go ./
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/mdrelay .

FROM alpine:3.21
RUN apk add --no-cache git openssh-client ca-certificates
COPY --from=build /out/mdrelay /usr/local/bin/mdrelay
USER 1000:1000
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD ["/usr/local/bin/mdrelay", "healthcheck"]
ENTRYPOINT ["/usr/local/bin/mdrelay"]
CMD ["serve", "--config", "/config/mdrelay.json"]
