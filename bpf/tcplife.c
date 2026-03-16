// SPDX-License-Identifier: GPL-2.0
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_endian.h>

#define AF_INET   2
#define AF_INET6  10

#define TCP_ESTABLISHED 1
#define TCP_SYN_SENT    2
#define TCP_SYN_RECV    3
#define TCP_CLOSE       7

// 커넥션 시작 정보 (sk 포인터를 키로 저장)
struct conn_info {
    u64  start_ts;
    u32  pid;
    u8   comm[16];
};

// 유저스페이스로 전달할 이벤트
struct event {
    u32  pid;
    u8   comm[16];
    u16  family;
    u8   saddr[16];
    u8   daddr[16];
    u16  sport;
    u16  dport;
    u64  tx_bytes;
    u64  rx_bytes;
    u64  span_us;
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 10240);
    __type(key, u64);           // sk 포인터
    __type(value, struct conn_info);
} start SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 24); // 16MB
} events SEC(".maps");

SEC("tracepoint/sock/inet_sock_set_state")
int tracepoint__sock__inet_sock_set_state(struct trace_event_raw_inet_sock_set_state *ctx)
{
    // TCP 프로토콜만 처리
    if (ctx->protocol != IPPROTO_TCP)
        return 0;

    u16 family = ctx->family;
    if (family != AF_INET && family != AF_INET6)
        return 0;

    u64 sk_ptr = (u64)ctx->skaddr;
    int newstate = ctx->newstate;
    int oldstate = ctx->oldstate;

    // SYN_SENT(클라이언트) 또는 SYN_RECV(서버) 진입 시 시작 정보 저장
    if (newstate == TCP_SYN_SENT || newstate == TCP_SYN_RECV) {
        struct conn_info info = {};
        info.start_ts = bpf_ktime_get_ns();
        info.pid = bpf_get_current_pid_tgid() >> 32;
        bpf_get_current_comm(&info.comm, sizeof(info.comm));
        bpf_map_update_elem(&start, &sk_ptr, &info, BPF_ANY);
        return 0;
    }

    // ESTABLISHED 진입 시 PID를 업데이트 (서버 측 accept() 이후 PID)
    if (newstate == TCP_ESTABLISHED && oldstate == TCP_SYN_RECV) {
        struct conn_info *infop = bpf_map_lookup_elem(&start, &sk_ptr);
        if (infop) {
            u32 pid = bpf_get_current_pid_tgid() >> 32;
            if (pid != 0)
                infop->pid = pid;
            bpf_get_current_comm(&infop->comm, sizeof(infop->comm));
        }
        return 0;
    }

    // CLOSE 진입 시 이벤트 전송
    if (newstate != TCP_CLOSE)
        return 0;

    struct conn_info *infop = bpf_map_lookup_elem(&start, &sk_ptr);
    if (!infop)
        return 0;

    u64 now = bpf_ktime_get_ns();
    u64 span_us = (now - infop->start_ts) / 1000;

    struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e) {
        bpf_map_delete_elem(&start, &sk_ptr);
        return 0;
    }

    e->pid     = infop->pid;
    e->family  = family;
    e->sport   = bpf_ntohs(ctx->sport);
    e->dport   = bpf_ntohs(ctx->dport);
    e->span_us = span_us;
    __builtin_memcpy(e->comm, infop->comm, sizeof(e->comm));

    if (family == AF_INET) {
        bpf_probe_read_kernel(e->saddr, 4,  ctx->saddr);
        bpf_probe_read_kernel(e->daddr, 4,  ctx->daddr);
    } else {
        bpf_probe_read_kernel(e->saddr, 16, ctx->saddr_v6);
        bpf_probe_read_kernel(e->daddr, 16, ctx->daddr_v6);
    }

    // 소켓에서 송수신 바이트 읽기 (CO-RE, tcp_sock으로 캐스팅)
    const struct tcp_sock *tp = (const struct tcp_sock *)ctx->skaddr;
    e->tx_bytes = BPF_CORE_READ(tp, bytes_sent);
    e->rx_bytes = BPF_CORE_READ(tp, bytes_received);

    bpf_ringbuf_submit(e, 0);
    bpf_map_delete_elem(&start, &sk_ptr);
    return 0;
}

char LICENSE[] SEC("license") = "GPL";
