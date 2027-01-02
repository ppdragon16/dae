// SPDX-License-Identifier: AGPL-3.0-only

package control

import (
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/rlimit"
	"golang.org/x/sys/unix"
)

func isEpermErr(err error) bool {
	// Never mistake a kernel BPF verifier rejection (which returns EACCES /
	// "permission denied" wrapped in *ebpf.VerifierError) for a missing-privilege
	// environment error.
	var ve *ebpf.VerifierError
	if errors.As(err, &ve) {
		return len(ve.Log) == 0 && errors.Is(ve.Cause, unix.EPERM)
	}
	if errors.Is(err, unix.EPERM) || errors.Is(err, unix.EACCES) {
		return true
	}
	msg := err.Error()
	return strings.Contains(msg, "operation not permitted") || strings.Contains(msg, "permission denied")
}

// skipOrRequireLiveBpf skips a live-kernel BPF test in unprivileged local
// environments, but fails hard when DAE_REQUIRE_LIVE_BPF_TEST=1 is set (as in
// CI) so a broken runner or missing privileges can never silently pass green.
func skipOrRequireLiveBpf(t *testing.T, format string, args ...any) {
	t.Helper()
	if os.Getenv("DAE_REQUIRE_LIVE_BPF_TEST") == "1" {
		t.Fatalf("live BPF test required (DAE_REQUIRE_LIVE_BPF_TEST=1): "+format, args...)
	}
	t.Skipf(format, args...)
}

func TestSkPidMapVerifierAndSocketRoundTrip(t *testing.T) {
	if os.Geteuid() != 0 {
		skipOrRequireLiveBpf(t, "requires root privileges to load eBPF objects")
	}
	if _, err := os.Stat("/sys/kernel/btf/vmlinux"); err != nil {
		skipOrRequireLiveBpf(t, "requires kernel BTF: %v", err)
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		// cilium/ebpf formats detectMemcgAccounting() errors with %s (unwrapped).
		if isEpermErr(err) {
			skipOrRequireLiveBpf(t, "cannot raise memlock rlimit: %v", err)
		}
		t.Fatalf("RemoveMemlock: %v", err)
	}

	var objs bpfObjects
	constants := bpfConstants(bpfDaeParamEnv{
		ControlPlanePid:      uint32(os.Getpid()),
		Dae0Ifindex:          1,
		Dae0PeerMac:          [6]byte{0x02, 0x00, 0x00, 0x00, 0x00, 0x01},
		UseRedirectPeer:      1,
		HasBpfGetCurrentTask: 1,
		TproxyReuseport:      1,
	}, 1234)
	if err := loadBpfObjectsWithConstants(&objs, nil, constants); err != nil {
		if isEpermErr(err) {
			skipOrRequireLiveBpf(t, "cannot load BPF objects: %v", err)
		}
		var ve *ebpf.VerifierError
		if errors.As(err, &ve) {
			t.Fatalf("verifier rejected BPF objects:\n%+v", ve)
		}
		t.Fatalf("loadBpfObjectsWithConstants: %v", err)
	}
	defer objs.Close()

	if got := objs.SkPidMap.Type(); got != ebpf.SkStorage {
		t.Fatalf("SkPidMap.Type() = %v, want %v", got, ebpf.SkStorage)
	}
	if got := objs.SkPidMap.MaxEntries(); got != 0 {
		t.Fatalf("SkPidMap.MaxEntries() = %d, want 0", got)
	}

	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM, 0)
	if err != nil {
		t.Fatalf("unix.Socket: %v", err)
	}
	key := int32(fd)
	want := bpfPidPname{Pid: 4242}
	for i, ch := range []byte("curl") {
		want.Pname[i] = int8(ch)
	}
	if err := objs.SkPidMap.Update(key, want, ebpf.UpdateAny); err != nil {
		_ = unix.Close(fd)
		t.Fatalf("SkPidMap.Update: %v", err)
	}
	var got bpfPidPname
	if err := objs.SkPidMap.Lookup(key, &got); err != nil {
		_ = unix.Close(fd)
		t.Fatalf("SkPidMap.Lookup: %v", err)
	}
	if got != want {
		_ = unix.Close(fd)
		t.Fatalf("SkPidMap.Lookup = %+v, want %+v", got, want)
	}

	if err := unix.Close(fd); err != nil {
		t.Fatalf("unix.Close: %v", err)
	}
	// Closing the fd releases the fd-table entry so subsequent lookups return
	// EBADF (kernel reclaims the underlying sk_storage when struct sock frees).
	if err := objs.SkPidMap.Lookup(key, &got); !errors.Is(err, unix.EBADF) {
		t.Fatalf("SkPidMap.Lookup after close err = %v, want EBADF", err)
	}
}
