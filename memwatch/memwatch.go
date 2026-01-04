package memwatch

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"os"
	"runtime"
	"sort"
	"time"

	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"
)

// ============================================================================
// Constants
// ============================================================================

const (
	// DefaultTopOffenders is the default number of top allocation sources to retrieve
	DefaultTopOffenders = 100

	// ThresholdCheckInterval is how often to check allocation thresholds
	ThresholdCheckInterval = 2 * time.Second

	// MaxReportedLeakers is the maximum number of leakers shown in threshold reports
	MaxReportedLeakers = 3

	// StackFrameSize is the size of each stack frame address in bytes
	StackFrameSize = 8

	// BytesPerMB for conversion
	BytesPerMB = 1024 * 1024
)

// ============================================================================
// Data Structures
// ============================================================================

// Monitor manages the eBPF memory watcher lifecycle and data retrieval.
type Monitor struct {
	objs *bpfObjects
	link link.Link
}

// AllocInfo represents memory allocation statistics for a single call site.
// Must match the C struct layout for binary compatibility.
type AllocInfo struct {
	Count uint64 // Number of allocations
	Bytes uint64 // Total bytes allocated
}

// ReportItem holds human-readable allocation data for one stack trace.
type ReportItem struct {
	Stack []string // Symbolized stack frames
	Count uint64   // Number of allocations
	Bytes uint64   // Total bytes allocated
}

// ============================================================================
// Lifecycle Management
// ============================================================================

// Start initializes the eBPF memory watcher and attaches it to runtime.mallocgc.
// Returns a Monitor that must be closed when done.
func Start() (*Monitor, error) {
	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, fmt.Errorf("removing memlock: %w", err)
	}

	objs, err := loadBPFProgram()
	if err != nil {
		return nil, err
	}

	uprobe, err := attachUprobe(objs)
	if err != nil {
		objs.Close()
		return nil, err
	}

	return &Monitor{
		objs: objs,
		link: uprobe,
	}, nil
}

// Close releases all eBPF resources.
func (m *Monitor) Close() error {
	if m.link != nil {
		m.link.Close()
	}
	if m.objs != nil {
		m.objs.Close()
	}
	return nil
}

// ============================================================================
// Data Retrieval
// ============================================================================

// GetTopOffenders returns the top N allocation sources sorted by bytes allocated.
func (m *Monitor) GetTopOffenders(n int) ([]ReportItem, error) {
	allocs, err := m.collectAllAllocations()
	if err != nil {
		return nil, err
	}

	sortByBytesDescending(allocs)

	return truncateResults(allocs, n), nil
}

// ClearMaps resets all eBPF allocation tracking data.
func (m *Monitor) ClearMaps() error {
	keysToDelete := m.collectAllStackIDs()

	for _, key := range keysToDelete {
		// Ignore "key not found" errors from concurrent deletions
		_ = m.objs.AllocCounts.Delete(key)
	}

	return nil
}

// ============================================================================
// Threshold Monitoring
// ============================================================================

// SetThreshold starts a background goroutine that monitors total allocations.
// When total bytes exceed the threshold, the callback is invoked with a report.
func (m *Monitor) SetThreshold(bytesThreshold uint64, callback func(string)) {
	go m.runThresholdMonitor(bytesThreshold, callback)
}

// ============================================================================
// Internal: BPF Setup
// ============================================================================

func loadBPFProgram() (*bpfObjects, error) {
	objs := &bpfObjects{}
	if err := loadBpfObjects(objs, nil); err != nil {
		return nil, fmt.Errorf("loading BPF objects: %w", err)
	}
	return objs, nil
}

func attachUprobe(objs *bpfObjects) (link.Link, error) {
	exePath, err := os.Executable()
	if err != nil {
		return nil, fmt.Errorf("getting executable path: %w", err)
	}

	exe, err := link.OpenExecutable(exePath)
	if err != nil {
		return nil, fmt.Errorf("opening executable: %w", err)
	}

	uprobe, err := exe.Uprobe("runtime.mallocgc", objs.TraceMallocgc, nil)
	if err != nil {
		return nil, fmt.Errorf("attaching uprobe: %w", err)
	}

	return uprobe, nil
}

// ============================================================================
// Internal: Data Collection
// ============================================================================

func (m *Monitor) collectAllAllocations() ([]ReportItem, error) {
	var allocs []ReportItem

	iter := m.objs.AllocCounts.Iterate()
	var stackID uint32
	var info AllocInfo

	for iter.Next(&stackID, &info) {
		allocs = append(allocs, ReportItem{
			Stack: m.symbolizeStack(stackID),
			Count: info.Count,
			Bytes: info.Bytes,
		})
	}

	if err := iter.Err(); err != nil {
		return nil, fmt.Errorf("iterating alloc_counts map: %w", err)
	}

	return allocs, nil
}

func (m *Monitor) collectAllStackIDs() []uint32 {
	var keys []uint32

	iter := m.objs.AllocCounts.Iterate()
	var stackID uint32
	var info AllocInfo

	for iter.Next(&stackID, &info) {
		keys = append(keys, stackID)
	}

	return keys
}

// ============================================================================
// Internal: Stack Symbolization
// ============================================================================

func (m *Monitor) symbolizeStack(stackID uint32) []string {
	addresses, err := m.readStackAddresses(stackID)
	if err != nil {
		return []string{err.Error()}
	}

	return m.resolveSymbols(addresses)
}

func (m *Monitor) readStackAddresses(stackID uint32) ([]uint64, error) {
	stackBytes, err := m.objs.StackTraces.LookupBytes(stackID)
	if err != nil {
		return nil, fmt.Errorf("<stack missing: %v>", err)
	}

	if len(stackBytes)%StackFrameSize != 0 {
		return nil, fmt.Errorf("<corrupt stack data>")
	}

	numFrames := len(stackBytes) / StackFrameSize
	addresses := make([]uint64, numFrames)

	if err := binary.Read(bytes.NewReader(stackBytes), binary.LittleEndian, &addresses); err != nil {
		return nil, fmt.Errorf("<decode error>")
	}

	return addresses, nil
}

func (m *Monitor) resolveSymbols(addresses []uint64) []string {
	var symbols []string

	for _, addr := range addresses {
		if addr == 0 {
			continue
		}
		symbols = append(symbols, symbolizeAddress(addr))
	}

	return symbols
}

func symbolizeAddress(addr uint64) string {
	fn := runtime.FuncForPC(uintptr(addr))
	if fn == nil {
		return fmt.Sprintf("0x%x", addr)
	}

	name := fn.Name()
	file, line := fn.FileLine(uintptr(addr))
	return fmt.Sprintf("%s (%s:%d)", name, file, line)
}

// ============================================================================
// Internal: Threshold Monitoring
// ============================================================================

func (m *Monitor) runThresholdMonitor(threshold uint64, callback func(string)) {
	ticker := time.NewTicker(ThresholdCheckInterval)
	defer ticker.Stop()

	for range ticker.C {
		m.checkThreshold(threshold, callback)
	}
}

func (m *Monitor) checkThreshold(threshold uint64, callback func(string)) {
	items, err := m.GetTopOffenders(DefaultTopOffenders)
	if err != nil {
		return
	}

	total := sumTotalBytes(items)
	if total > threshold {
		report := generateThresholdReport(total, items)
		callback(report)
	}
}

func sumTotalBytes(items []ReportItem) uint64 {
	var total uint64
	for _, item := range items {
		total += item.Bytes
	}
	return total
}

func generateThresholdReport(total uint64, items []ReportItem) string {
	report := fmt.Sprintf("🚨 TOTAL ALLOC: %d MB\nTop Leakers:\n", total/BytesPerMB)

	for i, item := range items {
		if i >= MaxReportedLeakers {
			break
		}
		report += formatLeakerEntry(i+1, item)
	}

	return report
}

func formatLeakerEntry(rank int, item ReportItem) string {
	entry := fmt.Sprintf("#%d: %d MB (%d allocs)\n", rank, item.Bytes/BytesPerMB, item.Count)

	for _, frame := range item.Stack {
		entry += fmt.Sprintf("   -> %s\n", frame)
	}

	return entry
}

// ============================================================================
// Internal: Utilities
// ============================================================================

func sortByBytesDescending(items []ReportItem) {
	sort.Slice(items, func(i, j int) bool {
		return items[i].Bytes > items[j].Bytes
	})
}

func truncateResults(items []ReportItem, max int) []ReportItem {
	if len(items) > max {
		return items[:max]
	}
	return items
}
