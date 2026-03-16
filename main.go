// go:build ignore で直接コンパイルを防ぐ

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc clang -cflags "-O2 -g -Wall -target bpf" Tcplife ./bpf/tcplife.c

package main

import (
	"embed"
	"log"
	"os"
	"os/signal"
	"syscall"
)

//go:embed web
var webFS embed.FS

func main() {
	if os.Geteuid() != 0 {
		log.Fatal("root 권한이 필요합니다. sudo로 실행하세요.")
	}

	events := make(chan Event, 256)

	go func() {
		if err := runEBPF(events); err != nil {
			log.Fatalf("eBPF 오류: %v", err)
		}
	}()

	srv := newServer(events, webFS)
	go func() {
		log.Println("서버 시작: http://localhost:8080")
		if err := srv.ListenAndServe(":8080"); err != nil {
			log.Fatalf("서버 오류: %v", err)
		}
	}()

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	<-sig
	log.Println("종료 중...")
}
