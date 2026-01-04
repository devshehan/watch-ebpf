package antiebpf

import (
	"fmt"

	"github.com/devshehan/watch-ebpf/memwatch"
)

// Init initializes the memory monitoring system.
// It detects the running binary and attaches eBPF probes to runtime.mallocgc.
//
// Usage:
//
//	monitor, err := watchebpf.Init()
//	if err != nil {
//	    log.Println("Failed to init anti-ebpf:", err)
//	}
//	defer monitor.Close()
//
// Root privileges (sudo) or CAP_BPF are required.
func Init() (*memwatch.Monitor, error) {
	m, err := memwatch.Start()
	if err != nil {
		return nil, fmt.Errorf("watch-ebpf init failed: %w", err)
	}
	return m, nil
}
