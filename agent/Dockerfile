# syntax=docker/dockerfile:1

# 默认使用可离线构建的 golang:1.27.5-alpine3.25；如需更小的运行镜像，
# 可用 --build-arg RUNTIME_IMAGE=gcr.io/distroless/static-debian12:nonroot 覆盖。
ARG RUNTIME_IMAGE=golang:1.27.5-alpine3.25

# agent 只依赖 Go 标准库，静态编译后可直接运行于精简基础镜像。
FROM golang:1.27.5-alpine3.25 AS builder
WORKDIR /src
COPY go.mod ./
COPY *.go ./
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags "-s -w" -o /out/rdgw-agent .

FROM ${RUNTIME_IMAGE}
COPY --from=builder /out/rdgw-agent /rdgw-agent
# 与 K8s 部署中 InitContainer 的 --uid-owner 10001 排除规则保持一致。
USER 10001:10001
EXPOSE 18080
ENTRYPOINT ["/rdgw-agent"]
