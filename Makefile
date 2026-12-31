all: client dummy server agent

client:
	go build -o client/client ./client

dummy:
	go build -o dummy/dummy ./dummy

server:
	go build -o server/server ./server

# agent 是独立 Go 模块，需在其模块目录下构建。
agent:
	cd agent && go build -o rdgw-agent .

test:
	go test -cover ./... -race
	cd agent && go test -cover ./... -race

.PHONY: all client dummy server agent test
