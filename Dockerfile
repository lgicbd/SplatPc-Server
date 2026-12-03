# The Go NEX server in a container. Same build as deploy/go_server.py: static binary, -trimpath, no CGO.
# Go is pinned to the version of go.mod so the binary matches one built by hand from the same revision.
FROM golang:1.27.3 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -buildvcs=false -o /out/splatoon-nex ./cmd/splatoon-nex

FROM alpine:3.21
ARG SOURCE_COMMIT=unknown
LABEL org.opencontainers.image.source="https://github.com/lgicbd/SplatPc-Server" \
      org.opencontainers.image.revision="${SOURCE_COMMIT}"
COPY --from=build /out/splatoon-nex /usr/local/bin/splatoon-nex
ENTRYPOINT ["/usr/local/bin/splatoon-nex"]
CMD ["--config", "/opt/splatoon/server.json", "--log", "/var/log/splatoon/nexserver-go.log"]
