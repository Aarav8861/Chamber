# Multi-stage production Dockerfile for CHAMBER Go Gateway
FROM golang:1.27-alpine AS builder
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/chamber ./cmd/chamber

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=builder /out/chamber /chamber
COPY policies/chamber.rego /policies/chamber.rego
ENV CHAMBER_LISTEN_ADDR=:8080
ENV CHAMBER_POLICY_PATH=/policies/chamber.rego
EXPOSE 8080
USER nonroot:nonroot
ENTRYPOINT ["/chamber"]
