package main

import (
	"encoding/binary"
	"fmt"
	"net"
	"time"

	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
)

// Event는 eBPF에서 수신한 TCP 연결 종료 이벤트입니다.
type Event struct {
	Timestamp time.Time
	PID       uint32
	Comm      string
	Family    uint16 // 4 or 6
	SAddr     string
	DAddr     string
	SPort     uint16
	DPort     uint16
	TxBytes   uint64
	RxBytes   uint64
	SpanUs    uint64
}

// bpfEvent는 BPF 링버퍼에서 읽는 raw 구조체입니다.
// tcplife.c의 struct event와 레이아웃이 일치해야 합니다.
type bpfEvent struct {
	PID     uint32
	Comm    [16]byte
	Family  uint16
	SAddr   [16]byte
	DAddr   [16]byte
	SPort   uint16
	DPort   uint16
	_       [6]byte // padding to align tx_bytes to 8
	TxBytes uint64
	RxBytes uint64
	SpanUs  uint64
}

func runEBPF(out chan<- Event) error {
	// RLIMIT_MEMLOCK 제한 해제 (구형 커널 대응)
	if err := rlimit.RemoveMemlock(); err != nil {
		return fmt.Errorf("rlimit: %w", err)
	}

	// bpf2go가 생성한 오브젝트 로드
	objs := TcplifeObjects{}
	if err := LoadTcplifeObjects(&objs, nil); err != nil {
		return fmt.Errorf("BPF 오브젝트 로드 실패: %w", err)
	}
	defer objs.Close()

	// tracepoint 어태치
	tp, err := link.Tracepoint("sock", "inet_sock_set_state", objs.TcplifePrograms.TracepointSockInetSockSetState, nil)
	if err != nil {
		return fmt.Errorf("tracepoint 어태치 실패: %w", err)
	}
	defer tp.Close()

	// 링버퍼 리더
	rd, err := ringbuf.NewReader(objs.TcplifeMaps.Events)
	if err != nil {
		return fmt.Errorf("ringbuf 리더 생성 실패: %w", err)
	}
	defer rd.Close()

	for {
		rec, err := rd.Read()
		if err != nil {
			return fmt.Errorf("ringbuf 읽기 오류: %w", err)
		}

		var raw bpfEvent
		if err := parseEvent(rec.RawSample, &raw); err != nil {
			continue
		}

		e := Event{
			Timestamp: time.Now(),
			PID:       raw.PID,
			Comm:      nullTermString(raw.Comm[:]),
			Family:    raw.Family,
			SPort:     raw.SPort,
			DPort:     raw.DPort,
			TxBytes:   raw.TxBytes,
			RxBytes:   raw.RxBytes,
			SpanUs:    raw.SpanUs,
		}

		if raw.Family == 2 { // AF_INET
			e.SAddr = net.IP(raw.SAddr[:4]).String()
			e.DAddr = net.IP(raw.DAddr[:4]).String()
		} else { // AF_INET6
			e.SAddr = net.IP(raw.SAddr[:16]).String()
			e.DAddr = net.IP(raw.DAddr[:16]).String()
		}

		select {
		case out <- e:
		default: // 채널이 꽉 차면 이벤트 드롭 (ringbuf 블로킹 방지)
		}
	}
}

func parseEvent(data []byte, e *bpfEvent) error {
	if len(data) < 4 {
		return fmt.Errorf("데이터 너무 짧음")
	}
	e.PID = binary.LittleEndian.Uint32(data[0:4])
	copy(e.Comm[:], data[4:20])
	e.Family = binary.LittleEndian.Uint16(data[20:22])
	copy(e.SAddr[:], data[22:38])
	copy(e.DAddr[:], data[38:54])
	e.SPort = binary.LittleEndian.Uint16(data[54:56])
	e.DPort = binary.LittleEndian.Uint16(data[56:58])
	// [58:64] padding
	e.TxBytes = binary.LittleEndian.Uint64(data[64:72])
	e.RxBytes = binary.LittleEndian.Uint64(data[72:80])
	e.SpanUs = binary.LittleEndian.Uint64(data[80:88])
	return nil
}

func nullTermString(b []byte) string {
	for i, c := range b {
		if c == 0 {
			return string(b[:i])
		}
	}
	return string(b)
}
