FROM golang:1.27.5-alpine3.25 AS builder
WORKDIR /app
COPY . .
RUN go mod download
RUN CGO_ENABLED=0 go build -o /app/tcp-client main.go

FROM registry.suse.com/bci/bci-micro:16.1@sha256:8e774758e9a9b081b777f4290a0779bdfe9d44f662793dd9fd1c5e79c8c5a156
COPY --from=builder /app/tcp-client .

RUN ls .

CMD ["./tcp-client"]
