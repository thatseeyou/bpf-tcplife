// go:build ignore で直接コンパイルを防ぐ

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc clang -cflags "-O2 -g -Wall -target bpf" Tcplife ./bpf/tcplife.c

package main

import (
	"embed"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"syscall"
)

//go:embed web
var webFS embed.FS

func findAvailablePort(start int) (int, error) {
	for port := start; port < 65536; port++ {
		ln, err := net.Listen("tcp4", fmt.Sprintf(":%d", port))
		if err == nil {
			ln.Close()
			return port, nil
		}
	}
	return 0, fmt.Errorf("사용 가능한 포트를 찾을 수 없습니다 (%d 이상)", start)
}

func main() {
	if os.Geteuid() != 0 {
		log.Fatal("root 권한이 필요합니다. sudo로 실행하세요.")
	}

	portFlag := flag.Int("port", 8080, "HTTP 서버 포트 번호")
	flag.Parse()

	port, err := findAvailablePort(*portFlag)
	if err != nil {
		log.Fatalf("포트 오류: %v", err)
	}
	if port != *portFlag {
		log.Printf("포트 %d 사용 중 → 포트 %d 로 대체합니다", *portFlag, port)
	}

	events := make(chan Event, 256)

	go func() {
		if err := runEBPF(events); err != nil {
			log.Fatalf("eBPF 오류: %v", err)
		}
	}()

	srv := newServer(events, webFS)
	go func() {
		addr := fmt.Sprintf(":%d", port)
		log.Printf("서버 시작: http://localhost:%d", port)
		if err := srv.ListenAndServe(addr); err != nil {
			log.Fatalf("서버 오류: %v", err)
		}
	}()

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	<-sig
	log.Println("종료 중...")
}
