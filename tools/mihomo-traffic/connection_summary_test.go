package statistic_test

import (
	"fmt"
	"github.com/gofrs/uuid/v5"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/tunnel/statistic"
	"testing"
	"time"
)

type summaryTracker struct {
	C.Connection
	info *statistic.TrackerInfo
}

func (t *summaryTracker) ID() string                   { return t.info.UUID.String() }
func (t *summaryTracker) Info() *statistic.TrackerInfo { return t.info }
func (t *summaryTracker) Close() error                 { return nil }
func TestConnectionSummaryBoundsAndNewest(t *testing.T) {
	manager := &statistic.Manager{}
	for i := 0; i < 1000; i++ {
		id, _ := uuid.NewV4()
		manager.Join(&summaryTracker{info: &statistic.TrackerInfo{UUID: id, Start: time.Unix(int64(i), 0), Metadata: &C.Metadata{Host: fmt.Sprintf("host-%d.example", i)}}})
	}
	manager.PushUploadedByType(17, C.Socks5)
	manager.PushDownloadedByType(29, C.Direct)
	summary := manager.ConnectionSummary(300)
	if summary.ConnectionCount != 1000 || len(summary.Connections) != 30 || summary.ProxyUploadTotal != 17 || summary.DirectDownloadTotal != 29 {
		t.Fatalf("invalid summary: %+v", summary)
	}
	if summary.Connections[0].Metadata.Host != "host-970.example" || summary.Connections[29].Metadata.Host != "host-999.example" {
		t.Fatal("summary did not retain the newest connections")
	}
	for _, limit := range []int{-1, 0} {
		if got := manager.ConnectionSummary(limit); len(got.Connections) != 0 || got.ConnectionCount != 1000 {
			t.Fatal("count-only summary changed totals")
		}
	}
}
