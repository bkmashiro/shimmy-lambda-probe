// Lambda kernel-feature probe.
//
// Build (static, linux/amd64 for Lambda):
//
//	GOOS=linux GOARCH=amd64 CGO_ENABLED=0 \
//	  go build -ldflags="-s -w" -o lambda-probe ./tools/lambda-probe
//
// Deploy to Lambda as a Go bootstrap binary or wrap in a thin Python/Node
// handler that execs it and returns stdout.
//
// Output: one JSON object per line, final line is "summary" with overall pass/fail.
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"unsafe"
)

// ---- result helpers --------------------------------------------------------

type result struct {
	Probe   string `json:"probe"`
	OK      bool   `json:"ok"`
	Detail  string `json:"detail,omitempty"`
	WarnMsg string `json:"warn,omitempty"`
}

var results []result

func emit(r result) {
	b, _ := json.Marshal(r)
	fmt.Println(string(b))
	results = append(results, r)
}

func pass(probe, detail string) {
	emit(result{Probe: probe, OK: true, Detail: detail})
}

func fail(probe, detail string) {
	emit(result{Probe: probe, OK: false, Detail: detail})
}

func warn(probe, detail, w string) {
	emit(result{Probe: probe, OK: true, Detail: detail, WarnMsg: w})
}

// errnoName maps common errno values to symbolic names.
func errnoName(e syscall.Errno) string {
	switch e {
	case syscall.EPERM:
		return "EPERM"
	case syscall.EACCES:
		return "EACCES"
	case syscall.EINVAL:
		return "EINVAL"
	case syscall.EFAULT:
		return "EFAULT"
	case syscall.ENOSYS:
		return "ENOSYS"
	case syscall.ENOMEM:
		return "ENOMEM"
	case syscall.EBUSY:
		return "EBUSY"
	default:
		return fmt.Sprintf("errno(%d)", int(e))
	}
}

// ---- probes ----------------------------------------------------------------

// 0. OS release identification
func probeOSRelease() {
	b, err := os.ReadFile("/etc/os-release")
	if err != nil {
		fail("os_release", err.Error())
		return
	}
	var id, version string
	for _, line := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(line, "ID=") {
			id = strings.Trim(strings.TrimPrefix(line, "ID="), `"`)
		}
		if strings.HasPrefix(line, "VERSION_ID=") {
			version = strings.Trim(strings.TrimPrefix(line, "VERSION_ID="), `"`)
		}
	}
	pass("os_release", fmt.Sprintf("ID=%s VERSION_ID=%s", id, version))
}

// 1. Basic /proc/self/status readable + capabilities
func probeProcStatus() {
	b, err := os.ReadFile("/proc/self/status")
	if err != nil {
		fail("proc_status_read", err.Error())
		return
	}
	var name, capEff string
	for _, line := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(line, "Name:") {
			name = strings.TrimSpace(strings.TrimPrefix(line, "Name:"))
		}
		if strings.HasPrefix(line, "CapEff:") {
			capEff = strings.TrimSpace(strings.TrimPrefix(line, "CapEff:"))
		}
	}
	pass("proc_status_read", fmt.Sprintf("Name=%s CapEff=%s", name, capEff))
}

// 2. Kernel version
func probeKernelVersion() {
	var u syscall.Utsname
	if err := syscall.Uname(&u); err != nil {
		fail("kernel_version", err.Error())
		return
	}
	b := make([]byte, 0, len(u.Release))
	for _, c := range u.Release {
		if c == 0 {
			break
		}
		b = append(b, byte(c))
	}
	pass("kernel_version", string(b))
}

// 3. /proc/self/pagemap readable
func probeProcPagemap() {
	f, err := os.Open("/proc/self/pagemap")
	if err != nil {
		fail("proc_pagemap_open", err.Error())
		return
	}
	f.Close()
	pass("proc_pagemap_open", "readable")
}

// 4. /proc/self/clear_refs writable with value "4" (soft-dirty reset)
func probeClearRefs() {
	err := os.WriteFile("/proc/self/clear_refs", []byte("4\n"), 0)
	if err != nil {
		fail("proc_clear_refs_write4", err.Error())
		return
	}
	pass("proc_clear_refs_write4", "soft-dirty reset: ok")
}

// 5. Soft-dirty round-trip
func probeSoftDirtyRoundTrip() {
	const pageSize = 4096
	b, err := syscall.Mmap(-1, 0, pageSize, syscall.PROT_READ|syscall.PROT_WRITE,
		syscall.MAP_PRIVATE|syscall.MAP_ANONYMOUS)
	if err != nil {
		fail("soft_dirty_roundtrip", "mmap failed: "+err.Error())
		return
	}
	defer syscall.Munmap(b)
	if err := os.WriteFile("/proc/self/clear_refs", []byte("4\n"), 0); err != nil {
		fail("soft_dirty_roundtrip", "clear_refs reset failed: "+err.Error())
		return
	}
	b[0] = 42
	addr := uintptr(unsafe.Pointer(&b[0]))
	pageIndex := addr / pageSize
	f, err := os.Open("/proc/self/pagemap")
	if err != nil {
		fail("soft_dirty_roundtrip", "pagemap open: "+err.Error())
		return
	}
	defer f.Close()
	var entry [8]byte
	offset := int64(pageIndex * 8)
	if _, err := f.ReadAt(entry[:], offset); err != nil {
		fail("soft_dirty_roundtrip", "pagemap read: "+err.Error())
		return
	}
	val := uint64(entry[0]) | uint64(entry[1])<<8 | uint64(entry[2])<<16 |
		uint64(entry[3])<<24 | uint64(entry[4])<<32 | uint64(entry[5])<<40 |
		uint64(entry[6])<<48 | uint64(entry[7])<<56
	softDirty := (val>>55)&1 == 1
	detail := fmt.Sprintf("pagemap entry=0x%016x soft_dirty_bit=%v", val, softDirty)
	if softDirty {
		pass("soft_dirty_roundtrip", detail)
	} else {
		fail("soft_dirty_roundtrip", detail+" (bit 55 not set — kernel may lack CONFIG_MEM_SOFT_DIRTY)")
	}
}

// 6. userfaultfd fd creation (unprivileged)
func probeUserfaultfdFd() {
	var nr uintptr
	switch runtime.GOARCH {
	case "amd64":
		nr = 323
	case "arm64":
		nr = 282
	default:
		warn("userfaultfd_fd", "unknown arch "+runtime.GOARCH, "skipped")
		return
	}
	fd, _, errno := syscall.Syscall(nr, syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0, 0)
	if errno != 0 {
		fail("userfaultfd_fd", "syscall failed: "+errnoName(errno))
		return
	}
	syscall.Close(int(fd))
	pass("userfaultfd_fd", "fd created and closed")
}

// 7. /proc/sys/vm/unprivileged_userfaultfd
func probeUnprivilegedUffdSysctl() {
	b, err := os.ReadFile("/proc/sys/vm/unprivileged_userfaultfd")
	if err != nil {
		fail("sysctl_unprivileged_uffd", "not readable: "+err.Error())
		return
	}
	val := strings.TrimSpace(string(b))
	n, _ := strconv.Atoi(val)
	if n == 1 {
		pass("sysctl_unprivileged_uffd", "value=1 (unprivileged uffd enabled)")
	} else {
		fail("sysctl_unprivileged_uffd", "value="+val+" (0 means uffd requires CAP_SYS_PTRACE)")
	}
}

// 8. /proc/self/smaps_rollup readable
func probeSmaps() {
	b, err := os.ReadFile("/proc/self/smaps_rollup")
	if err != nil {
		warn("proc_smaps_rollup", "not readable: "+err.Error(), "non-critical")
		return
	}
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	pass("proc_smaps_rollup", fmt.Sprintf("%d lines", len(lines)))
}

// 9a. Read vm.mmap_min_addr sysctl
func probeMmapMinAddr() {
	b, err := os.ReadFile("/proc/sys/vm/mmap_min_addr")
	if err != nil {
		fail("mmap_min_addr_sysctl", "not readable: "+err.Error())
		return
	}
	val := strings.TrimSpace(string(b))
	pass("mmap_min_addr_sysctl", "vm.mmap_min_addr="+val)
}

// 9b. mmap(addr=0, PROT_RW) — check whether returned address is actually 0
func probeMmapZero() {
	b, err := syscall.Mmap(-1, 0, 4096, syscall.PROT_READ|syscall.PROT_WRITE,
		syscall.MAP_PRIVATE|syscall.MAP_ANONYMOUS)
	if err != nil {
		fail("mmap_addr0_rw", "mmap failed: "+err.Error())
		return
	}
	actualAddr := uintptr(unsafe.Pointer(&b[0]))
	syscall.Munmap(b)
	detail := fmt.Sprintf("returned addr=0x%x (%d)", actualAddr, actualAddr)
	if actualAddr == 0 {
		pass("mmap_addr0_rw", detail+" — true null-page mapping")
	} else {
		warn("mmap_addr0_rw", detail+" — addr rounded up (mmap_min_addr>0)", "zpoline requires addr=0")
	}
}

// 9c. mmap(MAP_FIXED, addr=0, PROT_READ|PROT_EXEC) — zpoline trampoline test
//
// zpoline requires an executable mapping precisely at virtual address 0.
// MAP_FIXED forces the kernel to honour the requested address; if mmap_min_addr>0
// or PROT_EXEC is blocked, this returns EPERM/EACCES.
func probeMmapFixedZeroExec() {
	// MAP_FIXED = 0x10 on linux/amd64 and arm64
	const MAP_FIXED = 0x10
	b, _, errno := syscall.RawSyscall6(
		syscall.SYS_MMAP,
		0, // addr = 0
		4096,
		syscall.PROT_READ|syscall.PROT_EXEC,
		syscall.MAP_PRIVATE|syscall.MAP_ANONYMOUS|MAP_FIXED,
		^uintptr(0), // fd = -1
		0,
	)
	if errno != 0 {
		fail("mmap_fixed_zero_exec", errnoName(errno)+" — zpoline addr-0 PROT_EXEC trampoline not viable")
		return
	}
	syscall.Munmap((*[4096]byte)(unsafe.Pointer(b))[:])
	pass("mmap_fixed_zero_exec", "addr=0 PROT_EXEC mapping succeeded — zpoline trampoline viable")
}

// 9d. mmap(PROT_EXEC) — anonymous executable mapping
func probeMmapExec() {
	b, err := syscall.Mmap(-1, 0, 4096, syscall.PROT_READ|syscall.PROT_EXEC,
		syscall.MAP_PRIVATE|syscall.MAP_ANONYMOUS)
	if err != nil {
		fail("mmap_prot_exec", err.Error()+" — DynamoRIO/zpoline code cache not viable")
		return
	}
	syscall.Munmap(b)
	pass("mmap_prot_exec", "anonymous PROT_EXEC mapping succeeded")
}

// 10. /proc/self/mem writable
func probeProcMem() {
	f, err := os.OpenFile("/proc/self/mem", os.O_RDWR, 0)
	if err != nil {
		fail("proc_mem_rdwr", err.Error())
		return
	}
	f.Close()
	pass("proc_mem_rdwr", "writable")
}

// 11. clone(CLONE_NEWUSER) — user namespace creation
//
// Returns EPERM if user namespaces are disabled by the outer seccomp filter.
// On success the new namespace is immediately discarded via unshare().
func probeCloneNewUser() {
	var sysUnshare uintptr
	switch runtime.GOARCH {
	case "amd64":
		sysUnshare = 272
	case "arm64":
		sysUnshare = 97
	default:
		warn("clone_newuser", "unknown arch", "skipped")
		return
	}
	const CLONE_NEWUSER = 0x10000000
	_, _, errno := syscall.RawSyscall(sysUnshare, CLONE_NEWUSER, 0, 0)
	if errno != 0 {
		fail("clone_newuser", errnoName(errno)+" — user namespaces blocked (gVisor/nsjail/bubblewrap ruled out)")
		return
	}
	pass("clone_newuser", "user namespace creation permitted")
}

// 12. ptrace(PTRACE_TRACEME)
func probePtrace() {
	_, _, errno := syscall.RawSyscall6(syscall.SYS_PTRACE,
		syscall.PTRACE_TRACEME, 0, 0, 0, 0, 0)
	if errno != 0 {
		fail("ptrace_traceme", errnoName(errno)+" — ptrace blocked")
		return
	}
	pass("ptrace_traceme", "PTRACE_TRACEME succeeded")
}

// 13. seccomp() syscall availability
//
// Attempts SECCOMP_SET_MODE_FILTER (mode=2) with a nil filter pointer.
// EFAULT → seccomp syscall is accessible (nil pointer invalid, not blocked).
// EPERM  → outer seccomp filter blocks the seccomp syscall itself.
// EINVAL → mode or flags not recognised.
func probeSeccomp() {
	var sysSeccomp uintptr
	switch runtime.GOARCH {
	case "amd64":
		sysSeccomp = 317
	case "arm64":
		sysSeccomp = 277
	default:
		warn("seccomp_syscall", "unknown arch", "skipped")
		return
	}
	const SECCOMP_SET_MODE_FILTER = 2
	_, _, errno := syscall.RawSyscall(sysSeccomp, SECCOMP_SET_MODE_FILTER, 0, 0)
	switch errno {
	case syscall.EFAULT:
		pass("seccomp_syscall", "accessible (EFAULT on nil filter — syscall not blocked)")
	case syscall.EPERM:
		fail("seccomp_syscall", "EPERM — seccomp syscall blocked by outer filter")
	case syscall.EINVAL:
		pass("seccomp_syscall", "accessible (EINVAL on mode/flags)")
	default:
		warn("seccomp_syscall", errnoName(errno), "unexpected errno")
	}
}

// 14. Syscall User Dispatch (SUD) — requires Linux ≥ 5.11
//
// prctl(PR_SET_SYSCALL_USER_DISPATCH, PR_SYS_DISPATCH_ON, 0, 0, selector)
// On 5.10: EINVAL (unknown prctl option).
// On 5.11+: may succeed or return EFAULT on nil selector.
// EPERM: outer seccomp blocks prctl with this option.
func probeSUD() {
	const PR_SET_SYSCALL_USER_DISPATCH = 59
	const PR_SYS_DISPATCH_ON = 1
	// Pass a throwaway selector byte on the stack
	selector := byte(0)
	_, _, errno := syscall.RawSyscall6(syscall.SYS_PRCTL,
		PR_SET_SYSCALL_USER_DISPATCH,
		PR_SYS_DISPATCH_ON,
		0, 0,
		uintptr(unsafe.Pointer(&selector)),
		0,
	)
	switch errno {
	case 0:
		// Succeeded — turn it off immediately
		syscall.RawSyscall6(syscall.SYS_PRCTL, PR_SET_SYSCALL_USER_DISPATCH, 0, 0, 0, 0, 0)
		pass("syscall_user_dispatch", "SUD available (Linux ≥ 5.11)")
	case syscall.EINVAL:
		fail("syscall_user_dispatch", "EINVAL — SUD not supported (kernel < 5.11; Lazypoline inapplicable)")
	case syscall.EPERM:
		fail("syscall_user_dispatch", "EPERM — SUD blocked by seccomp")
	default:
		warn("syscall_user_dispatch", errnoName(errno), "unexpected errno")
	}
}

// 15. BPF syscall availability
//
// bpf(BPF_PROG_LOAD, nil, 0) — EFAULT means accessible, EPERM means blocked.
func probeBPF() {
	var sysBPF uintptr
	switch runtime.GOARCH {
	case "amd64":
		sysBPF = 321
	case "arm64":
		sysBPF = 280
	default:
		warn("bpf_syscall", "unknown arch", "skipped")
		return
	}
	const BPF_PROG_LOAD = 5
	_, _, errno := syscall.RawSyscall(sysBPF, BPF_PROG_LOAD, 0, 0)
	switch errno {
	case syscall.EFAULT:
		pass("bpf_syscall", "accessible (EFAULT on nil attr)")
	case syscall.EPERM:
		fail("bpf_syscall", "EPERM — BPF blocked by seccomp")
	case syscall.EINVAL:
		pass("bpf_syscall", "accessible (EINVAL on attr)")
	default:
		warn("bpf_syscall", errnoName(errno), "unexpected errno")
	}
}

// 16. io_uring availability
func probeIOUring() {
	const SYS_IO_URING_SETUP = 425
	_, _, errno := syscall.RawSyscall(SYS_IO_URING_SETUP, 0, 0, 0)
	switch errno {
	case syscall.EINVAL:
		pass("io_uring_setup", "accessible (EINVAL on 0 entries)")
	case syscall.EPERM:
		fail("io_uring_setup", "EPERM — io_uring blocked")
	case syscall.ENOSYS:
		fail("io_uring_setup", "ENOSYS — io_uring not compiled into kernel")
	default:
		warn("io_uring_setup", errnoName(errno), "unexpected errno")
	}
}

// 17. /proc/sys/kernel/yama/ptrace_scope
func probeYamaPtraceScope() {
	b, err := os.ReadFile("/proc/sys/kernel/yama/ptrace_scope")
	if err != nil {
		warn("yama_ptrace_scope", "not readable: "+err.Error(), "non-critical")
		return
	}
	val := strings.TrimSpace(string(b))
	pass("yama_ptrace_scope", "value="+val)
}

// 18. setrlimit — confirm resource limits settable
func probeSetrlimit() {
	// Try setting a RLIMIT_NOFILE limit — harmless and confirms syscall is not blocked
	var rl syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_NOFILE, &rl); err != nil {
		fail("setrlimit", "getrlimit: "+err.Error())
		return
	}
	// lower soft limit to cur/2 then restore — just tests the path
	orig := rl.Cur
	rl.Cur = orig / 2
	if err := syscall.Setrlimit(syscall.RLIMIT_NOFILE, &rl); err != nil {
		fail("setrlimit", "setrlimit RLIMIT_NOFILE: "+err.Error())
		return
	}
	rl.Cur = orig
	syscall.Setrlimit(syscall.RLIMIT_NOFILE, &rl)
	pass("setrlimit", fmt.Sprintf("RLIMIT_NOFILE settable (cur was %d)", orig))
}

// 19. fork()+exec() — subprocess spawning permitted?
func probeFork() {
	cmd := "/bin/true"
	if _, err := os.Stat(cmd); err != nil {
		cmd = "/usr/bin/true"
	}
	attr := &syscall.ProcAttr{
		Files: []uintptr{0, 1, 2},
	}
	pid, err := syscall.ForkExec(cmd, []string{"true"}, attr)
	if err != nil {
		fail("fork_exec", err.Error())
		return
	}
	var ws syscall.WaitStatus
	syscall.Wait4(pid, &ws, 0, nil)
	pass("fork_exec", fmt.Sprintf("pid=%d exit=%d", pid, ws.ExitStatus()))
}

// ---- summary ---------------------------------------------------------------

func main() {
	fmt.Println("# shimmy Lambda kernel-feature probe (comprehensive)")
	fmt.Println("# arch:", runtime.GOARCH, "| os:", runtime.GOOS)
	fmt.Println()

	// Environment identification
	probeOSRelease()
	probeKernelVersion()
	probeProcStatus()

	// /proc filesystem
	probeProcPagemap()
	probeClearRefs()
	probeSoftDirtyRoundTrip()
	probeSmaps()
	probeProcMem()
	probeYamaPtraceScope()

	// Userfaultfd
	probeUnprivilegedUffdSysctl()
	probeUserfaultfdFd()

	// mmap variants
	probeMmapMinAddr()
	probeMmapZero()
	probeMmapFixedZeroExec()
	probeMmapExec()

	// Sandboxing primitives
	probeCloneNewUser()
	probePtrace()
	probeSeccomp()
	probeSUD()
	probeBPF()
	probeIOUring()

	// Resource limits and process spawning
	probeSetrlimit()
	probeFork()

	// Summary
	var passed, failed int
	for _, r := range results {
		if r.OK {
			passed++
		} else {
			failed++
		}
	}

	type summary struct {
		Probe  string `json:"probe"`
		Passed int    `json:"passed"`
		Failed int    `json:"failed"`
		OK     bool   `json:"ok"`
	}
	b, _ := json.Marshal(summary{
		Probe:  "summary",
		Passed: passed,
		Failed: failed,
		OK:     failed == 0,
	})
	fmt.Println()
	fmt.Println(string(b))

	if failed > 0 {
		os.Exit(1)
	}
}
