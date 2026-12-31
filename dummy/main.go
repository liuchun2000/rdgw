package main

import (
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"sync/atomic"
	"time"
)

var (
	counter int64
	listen  string
)

// newHandler 返回按请求累计计数并记录耗时的静态文件服务处理器。
func newHandler(dir string, out io.Writer) http.Handler {
	return http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
		start := time.Now()
		next := atomic.AddInt64(&counter, 1)
		http.FileServer(http.Dir(dir)).ServeHTTP(rw, req)
		fmt.Fprintln(out, "request", next, time.Now().Sub(start))
	})
}

func main() {
	flag.StringVar(&listen, "listen", ":8125", "Listen address")
	flag.Parse()

	fmt.Println("listening ", listen)
	http.ListenAndServe(listen, newHandler("./", os.Stdout))
}
