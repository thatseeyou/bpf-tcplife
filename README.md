# tcplife

TCP 연결의 수명(lifetime)을 eBPF로 추적하여 웹 브라우저에서 실시간으로 보여주는 도구입니다.
연결이 종료될 때마다 PID, 프로세스명, 주소/포트, 송수신 바이트, 지속 시간을 기록합니다.

## 화면

연결이 닫힐 때마다 테이블에 한 줄씩 추가됩니다. 프로세스명·IP·포트로 필터링하거나 일시정지할 수 있습니다.

## 실행

```bash
# 빌드 (처음 한 번)
make

# 실행 (root 권한 필요)
sudo ./tcplife

# 브라우저에서 열기
open http://localhost:8080
```

---

## eBPF 학습 관점에서 보는 구조

이 프로젝트는 다음 eBPF 개념들이 실제로 어떻게 맞물리는지 보여줍니다.

### 1. 어떤 훅을 쓰는가 — tracepoint

```
tracepoint/sock/inet_sock_set_state
```

TCP 소켓의 상태가 바뀔 때마다 커널이 이 tracepoint를 호출합니다.
`SYN_SENT → ESTABLISHED → ... → CLOSE` 같은 상태 전이가 모두 여기로 지나갑니다.

kprobe 대신 tracepoint를 쓰는 이유는 **안정적인 ABI** 때문입니다.
kprobe는 커널 함수의 내부 심볼에 붙기 때문에 커널 버전이 바뀌면 함수명이나 인자가 달라질 수 있습니다.
tracepoint는 커널이 명시적으로 "이 인터페이스는 안정적"이라고 보장하는 지점입니다.

### 2. 커널 구조체를 어떻게 읽는가 — CO-RE + vmlinux.h

```c
// bpf/tcplife.c
const struct tcp_sock *tp = (const struct tcp_sock *)ctx->skaddr;
e->tx_bytes = BPF_CORE_READ(tp, bytes_sent);
```

eBPF 프로그램은 커널 메모리를 직접 역참조할 수 없습니다. 대신 두 가지 방법이 있습니다.

- `bpf_probe_read_kernel()` — 안전하게 커널 메모리를 복사
- `BPF_CORE_READ()` — CO-RE(Compile Once, Run Everywhere) 방식

**CO-RE**는 컴파일 시점의 구조체 레이아웃과 런타임 커널의 레이아웃이 달라도 자동으로 올바른 오프셋을 찾아줍니다.
이를 위해 커널의 BTF(BPF Type Format) 정보를 사용합니다.

**vmlinux.h**는 이 BTF 정보 전체를 C 헤더 파일로 변환한 것입니다:

```bash
bpftool btf dump file /sys/kernel/btf/vmlinux format c > bpf/vmlinux.h
```

이 파일 하나로 `linux/tcp.h`, `linux/socket.h` 등 수십 개의 커널 헤더를 대체합니다.
덕분에 BPF 프로그램이 특정 커널 헤더 버전에 묶이지 않습니다.

### 3. 이벤트를 어떻게 전달하는가 — Ring Buffer

BPF 프로그램(커널)과 유저스페이스(Go) 사이의 데이터 통로로 **BPF Ring Buffer**를 사용합니다.

```c
// 커널: 이벤트 공간 예약 후 제출
struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
// ... 데이터 채우기 ...
bpf_ringbuf_submit(e, 0);
```

Ring Buffer는 이전 세대인 Perf Event Array보다 나은 이유:
- 여러 CPU가 하나의 버퍼를 공유 → 메모리 효율적
- 복사 없이 포인터를 직접 유저스페이스에 전달 가능
- 이벤트 순서 보장

### 4. 상태를 어떻게 기억하는가 — BPF Hash Map

커넥션이 시작할 때(`SYN_SENT`)와 끝날 때(`CLOSE`) 사이에 시간이 흐릅니다.
eBPF 프로그램은 호출될 때마다 컨텍스트가 초기화되므로, 중간 상태를 저장할 공간이 필요합니다.
이를 **BPF Map**이 담당합니다.

```c
// 소켓 포인터(sk)를 키로, 시작 시각과 PID를 값으로 저장
struct { ... } start SEC(".maps");  // BPF_MAP_TYPE_HASH

// SYN_SENT: 저장
bpf_map_update_elem(&start, &sk_ptr, &info, BPF_ANY);

// CLOSE: 조회 후 삭제
struct conn_info *infop = bpf_map_lookup_elem(&start, &sk_ptr);
bpf_map_delete_elem(&start, &sk_ptr);
```

---

## cilium/ebpf 라이브러리의 역할

Go에서 eBPF를 다루려면 커널과 직접 소통해야 합니다. cilium/ebpf는 이 저수준 작업 전체를 추상화합니다.

### bpf2go — 빌드 파이프라인 자동화

```go
//go:generate go run github.com/cilium/ebpf/cmd/bpf2go \
    -cc clang -cflags "-O2 -g -Wall -target bpf" \
    Tcplife ./bpf/tcplife.c
```

`go generate`를 실행하면 bpf2go가 다음을 자동으로 처리합니다:

1. `clang`으로 `tcplife.c`를 BPF 바이트코드(`.o` 파일)로 컴파일
2. 컴파일된 바이트코드를 Go 파일 안에 바이트 슬라이스로 embed
3. BPF 맵/프로그램에 대응하는 Go 타입 자동 생성

생성 결과물:
```
tcplife_bpfel.go   ← little-endian용 Go 바인딩 (x86, ARM)
tcplife_bpfeb.go   ← big-endian용 Go 바인딩 (s390x 등)
tcplife_bpfel.o    ← 컴파일된 BPF 바이트코드
```

덕분에 배포 시 별도의 `.o` 파일이 필요 없습니다. Go 바이너리 하나에 BPF 코드가 내장됩니다.

### 런타임 — 로드, 어태치, 읽기

```go
// 1. BPF 오브젝트를 커널에 로드 (syscall bpf(BPF_PROG_LOAD) 내부 호출)
objs := TcplifeObjects{}
LoadTcplifeObjects(&objs, nil)

// 2. tracepoint에 프로그램을 연결
tp, _ := link.Tracepoint("sock", "inet_sock_set_state",
    objs.TracepointSockInetSockSetState, nil)

// 3. Ring Buffer에서 이벤트 읽기
rd, _ := ringbuf.NewReader(objs.Events)
rec, _ := rd.Read()
```

cilium/ebpf 없이 이 작업을 하려면 `bpf()` 시스템 콜을 직접 호출하고, ELF 파일을 파싱하고, BTF 정보를 처리해야 합니다. cilium/ebpf는 이 모든 과정을 Go 타입 안전한 API로 감싸줍니다.

---

## 프로젝트 구조

```
tcplife/
├── bpf/
│   ├── tcplife.c         # eBPF 프로그램 (커널 공간에서 실행)
│   └── vmlinux.h         # BTF에서 추출한 커널 타입 정의 전체
├── web/
│   └── index.html        # 실시간 UI (SSE + vanilla JS)
├── main.go               # 진입점, go:generate 지시어
├── ebpf.go               # BPF 로드·어태치·링버퍼 파싱
├── server.go             # HTTP 서버 + SSE 브로드캐스트
├── tcplife_bpfel.go      # bpf2go 자동 생성 (수정 금지)
└── Makefile
```

## 요구 사항

| 항목 | 버전 |
|------|------|
| Linux 커널 | 5.8 이상 (Ring Buffer 지원) |
| Go | 1.21 이상 |
| clang | 11 이상 |
| bpftool | 커널과 동일 버전 권장 |
| 권한 | root 또는 `CAP_BPF` + `CAP_NET_ADMIN` |

## 참고

- [BCC tcplife](https://github.com/iovisor/bcc/blob/master/tools/tcplife.py) — 이 도구의 원형
- [cilium/ebpf](https://github.com/cilium/ebpf) — Go eBPF 라이브러리
- [Linux tracepoint: inet_sock_set_state](https://www.kernel.org/doc/html/latest/networking/index.html)
