package memwatch

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -target amd64 bpf c/memwatch.c -- -I/usr/include/x86_64-linux-gnu
