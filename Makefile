.PHONY: all generate build clean

ARCH := $(shell uname -m | sed 's/x86_64/amd64/;s/aarch64/arm64/')
BPF_CFLAGS := -O2 -g -Wall -target bpf -D__TARGET_ARCH_$(ARCH)

all: generate build

# vmlinux.h 생성 (BTF 필요)
bpf/vmlinux.h:
	bpftool btf dump file /sys/kernel/btf/vmlinux format c > $@

# bpf2go로 BPF 컴파일 + Go 바인딩 생성
generate: bpf/vmlinux.h
	go generate ./...

# Go 바이너리 빌드
build:
	go build -o tcplife .

clean:
	rm -f tcplife tcplife_bpf*.go tcplife_bpf*.o
