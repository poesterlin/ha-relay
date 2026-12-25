FROM golang:1.27 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY *.go ./
COPY web/ web/
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /relay .

FROM scratch
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=build /relay /relay
USER 65532:65532
ENV DATA_DIR=/data ADMIN_ADDR=:8787 API_ADDR=:8788
EXPOSE 8787 8788
ENTRYPOINT ["/relay"]
