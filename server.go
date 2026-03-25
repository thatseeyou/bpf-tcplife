package main

import (
	"embed"
	"encoding/json"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"sync"
	"time"
)

type Server struct {
	mux     *http.ServeMux
	clients map[chan []byte]struct{}
	mu      sync.RWMutex
}

func newServer(events <-chan Event, webFS embed.FS) *Server {
	s := &Server{
		mux:     http.NewServeMux(),
		clients: make(map[chan []byte]struct{}),
	}

	// 이벤트를 SSE 클라이언트들에게 브로드캐스트
	go s.broadcast(events)

	// 정적 파일 서빙 (web/ 디렉토리)
	sub, _ := fs.Sub(webFS, "web")
	s.mux.Handle("/", http.FileServer(http.FS(sub)))

	// SSE 엔드포인트
	s.mux.HandleFunc("/api/events", s.handleSSE)

	return s
}

func (s *Server) ListenAndServe(addr string) error {
	ln, err := net.Listen("tcp4", addr)
	if err != nil {
		return err
	}
	return http.Serve(ln, s.mux)
}

func (s *Server) handleSSE(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("Access-Control-Allow-Origin", "*")

	ch := make(chan []byte, 64)
	s.mu.Lock()
	s.clients[ch] = struct{}{}
	s.mu.Unlock()

	defer func() {
		s.mu.Lock()
		delete(s.clients, ch)
		s.mu.Unlock()
	}()

	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "SSE 미지원", http.StatusInternalServerError)
		return
	}

	// 연결 확인용 초기 메시지
	fmt.Fprintf(w, "data: {\"type\":\"connected\"}\n\n")
	flusher.Flush()

	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case data := <-ch:
			if _, err := fmt.Fprintf(w, "data: %s\n\n", data); err != nil {
				return
			}
			flusher.Flush()
		case <-ticker.C:
			// keepalive
			if _, err := fmt.Fprintf(w, ": keepalive\n\n"); err != nil {
				return
			}
			flusher.Flush()
		}
	}
}

func (s *Server) broadcast(events <-chan Event) {
	for e := range events {
		data, err := json.Marshal(map[string]any{
			"type":      "event",
			"timestamp": e.Timestamp.Format(time.RFC3339),
			"pid":       e.PID,
			"comm":      e.Comm,
			"family":    e.Family,
			"saddr":     e.SAddr,
			"daddr":     e.DAddr,
			"sport":     e.SPort,
			"dport":     e.DPort,
			"tx_bytes":  e.TxBytes,
			"rx_bytes":  e.RxBytes,
			"span_us":   e.SpanUs,
		})
		if err != nil {
			continue
		}

		s.mu.RLock()
		for ch := range s.clients {
			select {
			case ch <- data:
			default: // 슬로우 클라이언트는 이벤트 드롭
			}
		}
		s.mu.RUnlock()
	}
}
