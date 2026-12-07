package statistic_test

import (
	"bytes"
	"io"
	"net"
	"testing"

	"github.com/metacubex/mihomo/adapter/outbound"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/tunnel/statistic"
)

func TestClassifiedTrafficByAdapterTypeAndReset(t *testing.T) {
	m := &statistic.Manager{}
	for _, tp := range []C.AdapterType{C.Direct, C.Compatible} {
		m.PushUploadedByType(11, tp)
		m.PushDownloadedByType(13, tp)
	}
	for _, tp := range []C.AdapterType{C.Socks5, C.Http, C.Vless, C.Vmess, C.Trojan} {
		m.PushUploadedByType(17, tp)
		m.PushDownloadedByType(19, tp)
	}
	for _, tp := range []C.AdapterType{C.Reject, C.RejectDrop, C.Pass, C.PassRule, C.Rematch, C.Dns} {
		m.PushUploadedByType(23, tp)
		m.PushDownloadedByType(29, tp)
	}
	s := m.Snapshot()
	if s.DirectUploadTotal != 22 || s.DirectDownloadTotal != 26 || s.ProxyUploadTotal != 85 || s.ProxyDownloadTotal != 95 {
		t.Fatalf("wrong classified totals: %+v", s)
	}
	if s.UploadTotal != 22+85+6*23 || s.DownloadTotal != 26+95+6*29 {
		t.Fatalf("original global accounting changed: %+v", s)
	}
	m.ResetStatistic()
	s = m.Snapshot()
	if s.UploadTotal != 0 || s.DownloadTotal != 0 || s.ProxyUploadTotal != 0 || s.ProxyDownloadTotal != 0 || s.DirectUploadTotal != 0 || s.DirectDownloadTotal != 0 {
		t.Fatal("reset left classified totals behind")
	}
}

func TestShortTCPConnectionTotalsSurviveCloseAndNames(t *testing.T) {
	for _, test := range []struct {
		name  string
		tp    C.AdapterType
		proxy bool
	}{
		{"DIRECT", C.Socks5, true},
		{"REJECT", C.Vless, true},
		{"node-named-proxy", C.Direct, false},
		{"fallback", C.Compatible, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			m := &statistic.Manager{}
			local, remote := net.Pipe()
			defer remote.Close()
			conn := outbound.NewConn(local, outbound.NewBase(outbound.BaseOption{Name: test.name, Type: test.tp}))
			conn.AppendToChains(outbound.NewBase(outbound.BaseOption{Name: "DIRECT", Type: C.Selector}))
			tracker := statistic.NewTCPTracker(conn, m, &C.Metadata{}, nil, 7, 9, true)
			sent, received := bytes.Repeat([]byte{1}, 43), bytes.Repeat([]byte{2}, 61)
			done := make(chan error, 1)
			go func() {
				data := make([]byte, len(sent))
				_, err := io.ReadFull(remote, data)
				if err == nil && !bytes.Equal(data, sent) {
					t.Error("payload changed")
				}
				if err == nil {
					_, err = remote.Write(received)
				}
				done <- err
			}()
			if _, err := tracker.Write(sent); err != nil {
				t.Fatal(err)
			}
			data := make([]byte, len(received))
			if _, err := io.ReadFull(tracker, data); err != nil {
				t.Fatal(err)
			}
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			if err := tracker.Close(); err != nil {
				t.Fatal(err)
			}
			s := m.Snapshot()
			if len(s.Connections) != 0 || s.UploadTotal != 50 || s.DownloadTotal != 70 {
				t.Fatalf("short connection lost totals: %+v", s)
			}
			if test.proxy {
				if s.ProxyUploadTotal != 50 || s.ProxyDownloadTotal != 70 || s.DirectUploadTotal != 0 {
					t.Fatalf("proxy misclassified: %+v", s)
				}
			} else if s.DirectUploadTotal != 50 || s.DirectDownloadTotal != 70 || s.ProxyUploadTotal != 0 {
				t.Fatalf("direct misclassified: %+v", s)
			}
		})
	}
}

func TestUDPTrackerClassifiesOnceAndSurvivesClose(t *testing.T) {
	for _, tp := range []C.AdapterType{C.Direct, C.Socks5} {
		m := &statistic.Manager{}
		local, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		remote, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer remote.Close()
		base := outbound.NewBase(outbound.BaseOption{Name: "untrusted-node-name", Type: tp})
		tracker := statistic.NewUDPTracker(outbound.NewPacketConn(local, base), m, &C.Metadata{}, nil, 3, 5, true)
		if _, err := tracker.WriteTo([]byte("abcdefg"), remote.LocalAddr()); err != nil {
			t.Fatal(err)
		}
		buffer := make([]byte, 64)
		_, source, err := remote.ReadFrom(buffer)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := remote.WriteTo([]byte("123456789"), source); err != nil {
			t.Fatal(err)
		}
		if _, _, err := tracker.ReadFrom(buffer); err != nil {
			t.Fatal(err)
		}
		tracker.Close()
		s := m.Snapshot()
		if len(s.Connections) != 0 || s.UploadTotal != 10 || s.DownloadTotal != 14 {
			t.Fatalf("UDP total changed: %+v", s)
		}
		if tp == C.Direct {
			if s.DirectUploadTotal != 10 || s.DirectDownloadTotal != 14 || s.ProxyUploadTotal != 0 {
				t.Fatalf("wrong UDP direct: %+v", s)
			}
		} else if s.ProxyUploadTotal != 10 || s.ProxyDownloadTotal != 14 || s.DirectUploadTotal != 0 {
			t.Fatalf("wrong UDP proxy: %+v", s)
		}
	}
}

func TestInternalDialerTrackerDoesNotDoubleCount(t *testing.T) {
	m := &statistic.Manager{}
	local, remote := net.Pipe()
	defer remote.Close()
	conn := outbound.NewConn(local, outbound.NewBase(outbound.BaseOption{Name: "proxy", Type: C.Socks5}))
	tracker := statistic.NewTCPTracker(conn, m, &C.Metadata{}, nil, 11, 13, false)
	_, callbacks := tracker.UnwrapWriter()
	callbacks[0](17)
	_, callbacks = tracker.UnwrapReader()
	callbacks[0](19)
	tracker.Close()
	s := m.Snapshot()
	if s.UploadTotal != 0 || s.DownloadTotal != 0 || s.ProxyUploadTotal != 0 || s.ProxyDownloadTotal != 0 {
		t.Fatalf("internal dialer counted twice: %+v", s)
	}
}
