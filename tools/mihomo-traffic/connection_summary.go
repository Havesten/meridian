package statistic

import (
	"container/heap"
	"net/netip"
	"sort"
	"time"
)

// A summary traverses the live map without allocating or encoding a full
// snapshot. Only the newest bounded set of display records is retained.
type SummaryMetadata struct {
	Host            string     `json:"host"`
	SourceIP        netip.Addr `json:"sourceIP"`
	SourcePort      uint16     `json:"sourcePort,string"`
	DestinationIP   netip.Addr `json:"destinationIP"`
	DestinationPort uint16     `json:"destinationPort,string"`
	Network         string     `json:"network"`
}
type SummaryConnection struct {
	Metadata    SummaryMetadata `json:"metadata"`
	Rule        string          `json:"rule"`
	RulePayload string          `json:"rulePayload"`
	Chains      []string        `json:"chains"`
}
type ConnectionSummary struct {
	UploadTotal         int64               `json:"uploadTotal"`
	DownloadTotal       int64               `json:"downloadTotal"`
	ProxyUploadTotal    int64               `json:"proxyUploadTotal"`
	ProxyDownloadTotal  int64               `json:"proxyDownloadTotal"`
	DirectUploadTotal   int64               `json:"directUploadTotal"`
	DirectDownloadTotal int64               `json:"directDownloadTotal"`
	ConnectionCount     int                 `json:"connectionCount"`
	Connections         []SummaryConnection `json:"connections"`
}
type summaryEntry struct {
	start time.Time
	info  *TrackerInfo
}
type summaryHeap []summaryEntry

func (h summaryHeap) Len() int           { return len(h) }
func (h summaryHeap) Less(i, j int) bool { return h[i].start.Before(h[j].start) }
func (h summaryHeap) Swap(i, j int)      { h[i], h[j] = h[j], h[i] }
func (h *summaryHeap) Push(v any)        { *h = append(*h, v.(summaryEntry)) }
func (h *summaryHeap) Pop() any          { old := *h; v := old[len(old)-1]; *h = old[:len(old)-1]; return v }
func summaryText(s string) string {
	if len(s) > 1024 {
		return s[:1024]
	}
	return s
}

func (m *Manager) ConnectionSummary(limit int) *ConnectionSummary {
	if limit < 0 {
		limit = 0
	}
	if limit > 30 {
		limit = 30
	}
	selected := make(summaryHeap, 0, limit)
	count := 0
	m.Range(func(c Tracker) bool {
		count++
		if limit == 0 {
			return true
		}
		info := c.Info()
		if info == nil {
			return true
		}
		item := summaryEntry{info.Start, info}
		if len(selected) < limit {
			heap.Push(&selected, item)
		} else if selected[0].start.Before(item.start) {
			selected[0] = item
			heap.Fix(&selected, 0)
		}
		return true
	})
	sort.Slice(selected, func(i, j int) bool { return selected[i].start.Before(selected[j].start) })
	result := &ConnectionSummary{UploadTotal: m.uploadTotal.Load(), DownloadTotal: m.downloadTotal.Load(), ProxyUploadTotal: m.proxyUploadTotal.Load(), ProxyDownloadTotal: m.proxyDownloadTotal.Load(), DirectUploadTotal: m.directUploadTotal.Load(), DirectDownloadTotal: m.directDownloadTotal.Load(), ConnectionCount: count, Connections: make([]SummaryConnection, 0, len(selected))}
	for _, entry := range selected {
		info := entry.info
		record := SummaryConnection{Rule: summaryText(info.Rule), RulePayload: summaryText(info.RulePayload), Chains: make([]string, 0, 16)}
		if md := info.Metadata; md != nil {
			record.Metadata = SummaryMetadata{summaryText(md.Host), md.SrcIP, md.SrcPort, md.DstIP, md.DstPort, md.NetWork.String()}
		}
		for i, name := range info.Chain {
			if i >= 16 {
				break
			}
			record.Chains = append(record.Chains, summaryText(name))
		}
		result.Connections = append(result.Connections, record)
	}
	return result
}
