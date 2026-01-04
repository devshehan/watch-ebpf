// +build ignore

#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

// ============================================================================
// Architecture-specific definitions (x86_64)
// ============================================================================

struct pt_regs {
    unsigned long r15;
    unsigned long r14;
    unsigned long r13;
    unsigned long r12;
    unsigned long rbp;
    unsigned long rbx;
    unsigned long r11;
    unsigned long r10;
    unsigned long r9;
    unsigned long r8;
    unsigned long rax;
    unsigned long rcx;
    unsigned long rdx;
    unsigned long rsi;
    unsigned long rdi;
    unsigned long orig_rax;
    unsigned long rip;
    unsigned long cs;
    unsigned long eflags;
    unsigned long rsp;
    unsigned long ss;
};

// ============================================================================
// Constants
// ============================================================================

#define MAX_STACK_DEPTH     20
#define MAX_MAP_ENTRIES     10240

// ============================================================================
// Data structures
// ============================================================================

/**
 * AllocInfo - Tracks memory allocation statistics per stack trace
 * @count: Number of allocations from this call site
 * @bytes: Total bytes allocated from this call site
 */
struct AllocInfo {
    __u64 count;
    __u64 bytes;
};

// ============================================================================
// BPF Maps
// ============================================================================

/**
 * alloc_counts - Hash map storing allocation info keyed by stack trace ID
 */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, MAX_MAP_ENTRIES);
    __type(key, __u32);
    __type(value, struct AllocInfo);
} alloc_counts SEC(".maps");

/**
 * stack_traces - Stack trace storage for symbolization
 */
struct {
    __uint(type, BPF_MAP_TYPE_STACK_TRACE);
    __uint(max_entries, MAX_MAP_ENTRIES);
    __uint(key_size, sizeof(__u32));
    __uint(value_size, sizeof(__u64) * MAX_STACK_DEPTH);
} stack_traces SEC(".maps");

// ============================================================================
// Probe handlers
// ============================================================================

/**
 * trace_mallocgc - Uprobe handler for Go runtime's mallocgc function
 * @ctx: CPU register context at probe point
 *
 * Captures allocation size and stack trace for each heap allocation.
 * Uses Go 1.17+ register-based ABI where size parameter is in RAX.
 *
 * Return: Always returns 0 to continue execution
 */
SEC("uprobe/mallocgc")
int trace_mallocgc(struct pt_regs *ctx)
{
    __u32 stack_id;
    __u64 alloc_size;
    struct AllocInfo *info;
    struct AllocInfo initial = {0, 0};

    /* Capture user-space stack trace */
    stack_id = bpf_get_stackid(ctx, &stack_traces, BPF_F_USER_STACK);

    /* Extract allocation size from RAX (Go 1.17+ ABI on amd64) */
    alloc_size = ctx->rax;

    /* Lookup or create allocation info entry */
    info = bpf_map_lookup_elem(&alloc_counts, &stack_id);
    if (!info) {
        bpf_map_update_elem(&alloc_counts, &stack_id, &initial, BPF_NOEXIST);
        info = bpf_map_lookup_elem(&alloc_counts, &stack_id);
    }

    /* Update counters atomically (safe for concurrent goroutines) */
    if (info) {
        __sync_fetch_and_add(&info->count, 1);
        __sync_fetch_and_add(&info->bytes, alloc_size);
    }

    return 0;
}

// ============================================================================
// License
// ============================================================================

char LICENSE[] SEC("license") = "Dual MIT/GPL";
