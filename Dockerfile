FROM golang:alpine AS build
WORKDIR /src
COPY go.mod *.go ./
COPY web ./web
RUN go test ./... && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /root-access-mobile .

FROM scratch
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=build /root-access-mobile /root-access-mobile
EXPOSE 8080
VOLUME /config
HEALTHCHECK --interval=30s --timeout=5s CMD ["/root-access-mobile", "health"]
ENTRYPOINT ["/root-access-mobile"]
