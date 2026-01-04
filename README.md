# watch-ebpf

A simple Go library for tracking memory allocations using eBPF. It hooks into `runtime.mallocgc` to show you where your memory is going.

![watch-ebpf](img.png)

## What it does

- Tracks every memory allocation in your Go app
- Shows you which code paths are allocating the most memory
- Alerts you when allocations exceed a threshold
- All done in-kernel with minimal overhead

## Install

```bash
go get github.com/devshehan/watch-ebpf
```

## Quick Start

```go
package main

import (
    "log"
    
    watchepbf "github.com/devshehan/watch-ebpf"
)

func main() {
    // Start monitoring (needs root or CAP_BPF)
    monitor, err := watchebpf.Init()
    if err != nil {
        log.Fatal(err)
    }
    defer monitor.Close()

    // Your app runs here...
}
```

## API

### Initialize

```go
monitor, err := watchepbf.Init()
```

Returns a `*memwatch.Monitor` that manages the eBPF probes.

### Get Top Allocators

```go
items, err := monitor.GetTopOffenders(10)
for _, item := range items {
    fmt.Printf("%d bytes (%d allocations)\n", item.Bytes, item.Count)
    for _, frame := range item.Stack {
        fmt.Printf("  %s\n", frame)
    }
}
```

Each `ReportItem` contains:
- `Stack` - symbolized stack frames showing where the allocation happened
- `Count` - number of allocations from this call site
- `Bytes` - total bytes allocated

### Set Threshold Alert

```go
// Alert when total allocations exceed 100MB
monitor.SetThreshold(100*1024*1024, func(report string) {
    log.Println(report)
})
```

Runs a background check every 2 seconds. When exceeded, you get a report like:

```
🚨 TOTAL ALLOC: 150 MB
Top Leakers:
#1: 80 MB (1000 allocs)
   -> main.leakyFunction (/app/main.go:42)
   -> main.main (/app/main.go:10)
#2: 45 MB (500 allocs)
   -> encoding/json.Marshal (...)
```

### Clear Data

```go
monitor.ClearMaps()
```

Resets all allocation tracking. Useful if you want fresh data.

### Cleanup

```go
monitor.Close()
```

Detaches probes and frees resources. Always call this when done.

## Requirements

- Linux kernel 4.18+
- Root privileges or `CAP_BPF` capability
- Go 1.24+

## How it works

The library attaches a uprobe to `runtime.mallocgc` (Go's memory allocator). Every allocation gets logged with its stack trace into an eBPF map. When you call `GetTopOffenders()`, it reads the map, symbolizes the stacks, and sorts by bytes allocated.

## License

MIT
