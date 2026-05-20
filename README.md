# shimmy-lambda-probe

Kernel-feature probe for the **Shimmy** secure code evaluation project.

Deployed as a static Go binary wrapped in a Python Lambda handler to characterise
which kernel features and syscalls are available inside an AWS Lambda execution
environment — information needed to select a viable memory snapshot/restore
strategy for WASM-based sandboxing.

## What it probes

| Probe | Purpose |
|---|---|
| `os_release` / `kernel_version` | Identify runtime (AL2 vs AL2023) and kernel |
| `soft_dirty_roundtrip` | Test `CONFIG_MEM_SOFT_DIRTY` (pagemap bit 55) |
| `userfaultfd_fd` / `UFFDIO_REGISTER_MODE_WP` | Test uffd write-protect mode |
| `mmap_min_addr_sysctl` | Read `vm.mmap_min_addr` |
| `mmap_addr0_rw` | Test whether `mmap(addr=0)` returns a null-page mapping |
| `mmap_fixed_zero_exec` | `mmap(MAP_FIXED, addr=0, PROT_EXEC)` — zpoline trampoline viability |
| `mmap_prot_exec` | Anonymous `mmap(PROT_EXEC)` — DynamoRIO code cache viability |
| `clone_newuser` | `unshare(CLONE_NEWUSER)` — user namespace availability |
| `ptrace_traceme` | `ptrace(PTRACE_TRACEME)` |
| `seccomp_syscall` | Whether the `seccomp()` syscall itself is blocked |
| `syscall_user_dispatch` | SUD / Lazypoline (requires Linux ≥ 5.11) |
| `bpf_syscall` | eBPF availability |
| `io_uring_setup` | io\_uring availability |
| `proc_mem_rdwr` | `/proc/self/mem` writable |
| `setrlimit` / `fork_exec` | Resource limits and subprocess spawning |

## Key findings (May 2026, eu-west-2)

- **AL2 (python3.11) and AL2023 (python3.12) run the same kernel**
  (`5.10.252-285.992.amzn2.x86_64`) with **identical seccomp policies**.
- `CONFIG_MEM_SOFT_DIRTY` is absent → soft-dirty snapshot strategy non-viable.
- `userfaultfd` fd creation is permitted (`vm.unprivileged_userfaultfd=1`),
  but `UFFDIO_REGISTER_MODE_WP` is blocked because wazero allocates WASM
  linear memory as `MAP_SHARED` (requires `MAP_PRIVATE`).
- `vm.mmap_min_addr=4096` → `mmap(MAP_FIXED, addr=0)` returns EPERM →
  zpoline trampoline definitively non-viable.
- Anonymous `mmap(PROT_EXEC)` is **permitted** (DynamoRIO's crash was due to
  `MAP_FIXED` at addr=0, not a blanket PROT_EXEC block).
- `clone(CLONE_NEWUSER)`, `ptrace`, `seccomp()`, `BPF`, `SUD` all EPERM.
- `setrlimit`, `fork`+`exec` permitted.
- Full `memcpy` snapshot/restore is the only viable incremental-restore strategy on Lambda.

## Raw results

- [`results-al2-python3.11.json`](results-al2-python3.11.json) — Amazon Linux 2, python3.11 runtime
- [`results-al2023-python3.12.json`](results-al2023-python3.12.json) — Amazon Linux 2023, python3.12 runtime

## Build & deploy

```bash
# Build (linux/amd64, static)
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 \
  go build -ldflags="-s -w" -o lambda-probe .

# One-shot deploy + invoke (requires aws cli, LAMBDA_PROBE_ROLE_ARN if first run)
./deploy-and-run.sh python3.11 eu-west-2   # AL2
./deploy-and-run.sh python3.12 eu-west-2   # AL2023
```

## Context

This probe was written as part of an MSc Computing Science project at Imperial
College London (2025–2026) investigating WASM-based sandboxing for the
[Shimmy](https://github.com/bkmashiro/shimmy-wasm-go) serverless code evaluation
system.
