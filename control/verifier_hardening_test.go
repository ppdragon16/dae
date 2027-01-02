// SPDX-License-Identifier: AGPL-3.0-only

package control

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/btf"
	"github.com/cilium/ebpf/features"
	"github.com/cilium/ebpf/rlimit"
	"github.com/daeuniverse/dae/common/consts"
	"golang.org/x/sys/unix"
)

func TestIsEpermErrRejectsVerifierError(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want bool
	}{
		{
			name: "verifier_eacces_with_log",
			err:  &ebpf.VerifierError{Cause: unix.EACCES, Log: []string{"invalid access"}},
			want: false,
		},
		{
			name: "verifier_eacces_empty_log",
			err:  &ebpf.VerifierError{Cause: unix.EACCES},
			want: false,
		},
		{
			name: "verifier_eperm_with_log",
			err:  &ebpf.VerifierError{Cause: unix.EPERM, Log: []string{"helper not allowed"}},
			want: false,
		},
		{
			name: "wrapped_verifier_eacces",
			err:  fmt.Errorf("load program: %w", &ebpf.VerifierError{Cause: unix.EACCES, Log: []string{"R6 offset"}}),
			want: false,
		},
		{
			name: "verifier_eperm_empty_log",
			err:  &ebpf.VerifierError{Cause: unix.EPERM},
			want: true,
		},
		{
			name: "plain_eperm",
			err:  unix.EPERM,
			want: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := isEpermErr(tc.err); got != tc.want {
				t.Fatalf("isEpermErr(%v) = %v, want %v", tc.err, got, tc.want)
			}
		})
	}
}

func TestRoutingEpochDoubleBufferMapSpecs(t *testing.T) {
	spec, err := loadBpf()
	if err != nil {
		t.Fatalf("loadBpf: %v", err)
	}
	wantRoutingMax := uint32(consts.RoutingEpochSlots * consts.MaxMatchSetLen)
	rm, ok := spec.Maps["routing_map"]
	if !ok {
		t.Fatal("routing_map missing from compiled BPF spec")
	}
	if rm.Type != ebpf.Array || rm.MaxEntries != wantRoutingMax {
		t.Fatalf("routing_map spec = type:%v max:%d, want Array max:%d", rm.Type, rm.MaxEntries, wantRoutingMax)
	}
	lpm, ok := spec.Maps["lpm_array_map"]
	if !ok {
		t.Fatal("lpm_array_map missing from compiled BPF spec")
	}
	wantLpmMax := wantRoutingMax + 8
	if lpm.Type != ebpf.ArrayOfMaps || lpm.MaxEntries != wantLpmMax {
		t.Fatalf("lpm_array_map spec = type:%v max:%d, want ArrayOfMaps max:%d", lpm.Type, lpm.MaxEntries, wantLpmMax)
	}
	meta, ok := spec.Maps["routing_meta_map"]
	if !ok {
		t.Fatal("routing_meta_map missing from compiled BPF spec")
	}
	if meta.Type != ebpf.Array || meta.KeySize != 4 || meta.ValueSize != 4 || meta.MaxEntries != consts.RoutingEpochSlots {
		t.Fatalf("routing_meta_map spec = %+v, want Array 4/4/%d", meta, consts.RoutingEpochSlots)
	}
	epoch, ok := spec.Maps["active_routing_epoch_map"]
	if !ok {
		t.Fatal("active_routing_epoch_map missing from compiled BPF spec")
	}
	if epoch.Type != ebpf.Array || epoch.KeySize != 4 || epoch.ValueSize != 4 || epoch.MaxEntries != 1 {
		t.Fatalf("active_routing_epoch_map spec = %+v, want Array 4/4/1", epoch)
	}
}

func TestRetireGraceMapSpec(t *testing.T) {
	spec, err := loadBpf()
	if err != nil {
		t.Fatalf("loadBpf: %v", err)
	}
	inner, ok := spec.Maps["retire_grace_inner"]
	if !ok {
		t.Fatal("retire_grace_inner missing from compiled BPF spec")
	}
	if inner.Type != ebpf.Array || inner.KeySize != 4 || inner.ValueSize != 4 || inner.MaxEntries != 1 {
		t.Fatalf("retire_grace_inner spec = %+v, want Array 4/4/1", inner)
	}
	root, ok := spec.Maps["retire_grace_root"]
	if !ok {
		t.Fatal("retire_grace_root missing from compiled BPF spec")
	}
	if root.Type != ebpf.ArrayOfMaps || root.KeySize != 4 || root.ValueSize != 4 || root.MaxEntries != 1 {
		t.Fatalf("retire_grace_root spec = %+v, want ArrayOfMaps 4/4/1", root)
	}
	if root.InnerMap == nil {
		t.Fatal("retire_grace_root.InnerMap is nil")
	}
	if root.InnerMap.Type != ebpf.Array || root.InnerMap.KeySize != 4 || root.InnerMap.ValueSize != 4 || root.InnerMap.MaxEntries != 1 {
		t.Fatalf("retire_grace_root.InnerMap = %+v, want Array 4/4/1", root.InnerMap)
	}
}

func TestBpfStateWaitGracePeriodNoopAndHook(t *testing.T) {
	var nilState *bpfState
	if err := nilState.WaitGracePeriod(); err != nil {
		t.Fatalf("nil bpfState.WaitGracePeriod = %v, want nil", err)
	}
	if err := (&bpfState{}).WaitGracePeriod(); err != nil {
		t.Fatalf("zero bpfState.WaitGracePeriod = %v, want nil", err)
	}
	called := 0
	st := &bpfState{
		waitGracePeriodFn: func() error {
			called++
			return nil
		},
	}
	if err := st.WaitGracePeriod(); err != nil {
		t.Fatalf("hooked WaitGracePeriod = %v, want nil", err)
	}
	if called != 1 {
		t.Fatalf("called = %d, want 1", called)
	}
	wantErr := errors.New("boom")
	st.waitGracePeriodFn = func() error { return wantErr }
	if err := st.WaitGracePeriod(); !errors.Is(err, wantErr) {
		t.Fatalf("hooked WaitGracePeriod err = %v, want %v", err, wantErr)
	}
}

func TestLiveRetireGraceBarrier(t *testing.T) {
	if os.Geteuid() != 0 {
		skipOrRequireLiveBpf(t, "requires root privileges to create eBPF maps")
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		if isEpermErr(err) {
			skipOrRequireLiveBpf(t, "cannot raise memlock rlimit: %v", err)
		}
		t.Fatalf("RemoveMemlock: %v", err)
	}
	spec, err := loadBpf()
	if err != nil {
		t.Fatalf("loadBpf: %v", err)
	}
	inner, err := ebpf.NewMap(spec.Maps["retire_grace_inner"])
	if err != nil {
		if isEpermErr(err) {
			skipOrRequireLiveBpf(t, "cannot create retire_grace_inner: %v", err)
		}
		t.Fatalf("NewMap(retire_grace_inner): %v", err)
	}
	defer inner.Close()
	root, err := ebpf.NewMap(spec.Maps["retire_grace_root"])
	if err != nil {
		if isEpermErr(err) {
			skipOrRequireLiveBpf(t, "cannot create retire_grace_root: %v", err)
		}
		t.Fatalf("NewMap(retire_grace_root): %v", err)
	}
	defer root.Close()

	st := &bpfState{
		bpfObjects: &bpfObjects{
			bpfMaps: bpfMaps{
				RetireGraceInner: inner,
				RetireGraceRoot:  root,
			},
		},
	}
	if err := st.WaitGracePeriod(); err != nil {
		t.Fatalf("initial WaitGracePeriod: %v", err)
	}
	if err := st.WaitGracePeriod(); err != nil {
		t.Fatalf("second WaitGracePeriod: %v", err)
	}
}

func TestLiveLoadAllBpfPrograms(t *testing.T) {
	if os.Geteuid() != 0 {
		skipOrRequireLiveBpf(t, "requires root privileges to load eBPF programs")
	}
	if _, err := os.Stat("/sys/kernel/btf/vmlinux"); err != nil {
		skipOrRequireLiveBpf(t, "requires kernel BTF: %v", err)
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		if isEpermErr(err) {
			skipOrRequireLiveBpf(t, "cannot raise memlock rlimit: %v", err)
		}
		t.Fatalf("RemoveMemlock: %v", err)
	}
	hasBpfGetCurrentTask := uint8(0)
	if err := features.HaveProgramHelper(ebpf.CGroupSockAddr, asm.FnGetCurrentTask); err == nil {
		hasBpfGetCurrentTask = 1
	}
	hasRedirectPeer := uint8(0)
	if err := features.HaveProgramHelper(ebpf.SchedCLS, asm.FnRedirectPeer); err == nil {
		hasRedirectPeer = 1
	}
	peerMac := [6]byte{0x02, 0x00, 0x00, 0x00, 0x00, 0x01}
	profiles := []struct {
		name string
		env  bpfDaeParamEnv
		mark uint32
	}{
		{
			name: "full_features",
			env: bpfDaeParamEnv{
				ControlPlanePid:      uint32(os.Getpid()),
				Dae0Ifindex:          1,
				Dae0PeerMac:          peerMac,
				UseRedirectPeer:      hasRedirectPeer,
				HasBpfGetCurrentTask: hasBpfGetCurrentTask,
				TproxyReuseport:      2,
				DaensNetnsCookie:     1,
			},
			mark: 0x80000000,
		},
		{
			name: "legacy_fallback",
			env: bpfDaeParamEnv{
				ControlPlanePid:      uint32(os.Getpid()),
				Dae0Ifindex:          1,
				Dae0PeerMac:          peerMac,
				UseRedirectPeer:      0,
				HasBpfGetCurrentTask: 0,
				TproxyReuseport:      1,
				DaensNetnsCookie:     0,
			},
			mark: 0,
		},
	}
	for _, p := range profiles {
		t.Run(p.name, func(t *testing.T) {
			var obj bpfObjects
			constants := bpfConstants(p.env, p.mark)
			if err := loadBpfObjectsWithConstants(&obj, nil, constants); err != nil {
				if isEpermErr(err) {
					skipOrRequireLiveBpf(t, "cannot load eBPF programs: %v", err)
				}
				var ve *ebpf.VerifierError
				if errors.As(err, &ve) {
					t.Fatalf("BPF verifier rejected program:\n%+v", ve)
				}
				t.Fatalf("loadBpfObjectsWithConstants: %v", err)
			}
			defer obj.Close()
		})
	}
}

func unwrapBTFType(t btf.Type) btf.Type {
	for {
		switch v := t.(type) {
		case *btf.Typedef:
			t = v.Type
		case *btf.Const:
			t = v.Type
		case *btf.Volatile:
			t = v.Type
		case *btf.Restrict:
			t = v.Type
		default:
			return t
		}
	}
}

// TestBpfLinux612To74VerifierInvariants guards against two kernel verifier
// regressions called out in Honk's Linux 6.12-7.4 notes:
//  1. Linux >= 7.0 rejects BPF entry points whose Arg#0 BTF type is a struct
//     rather than a pointer.
//  2. Linux >= 7.4 rejects compiler-emitted memmove/memcpy calls in BPF code.
func TestBpfLinux612To74VerifierInvariants(t *testing.T) {
	spec, err := loadBpf()
	if err != nil {
		t.Fatalf("loadBpf: %v", err)
	}
	if len(spec.Programs) == 0 {
		t.Fatal("compiled BPF spec contains no programs")
	}
	for name, prog := range spec.Programs {
		if len(prog.Instructions) == 0 {
			t.Fatalf("program %s has no instructions", name)
		}
		fn := btf.FuncMetadata(&prog.Instructions[0])
		if fn == nil {
			t.Fatalf("program %s missing BTF FuncMetadata at instruction 0", name)
		}
		proto, ok := fn.Type.(*btf.FuncProto)
		if !ok {
			t.Fatalf("program %s FuncMetadata.Type = %T, want *btf.FuncProto", name, fn.Type)
		}
		if len(proto.Params) > 0 {
			arg0 := unwrapBTFType(proto.Params[0].Type)
			if _, isPtr := arg0.(*btf.Pointer); !isPtr {
				t.Fatalf("program %s Arg#0 BTF type = %T (%s), want *btf.Pointer (Linux >= 7.0 requirement)",
					name, arg0, arg0.TypeName())
			}
		}
		for i, ins := range prog.Instructions {
			ref := ins.Reference()
			if ref == "" {
				continue
			}
			lower := strings.ToLower(ref)
			if strings.Contains(lower, "memmove") || strings.Contains(lower, "memcpy") {
				t.Fatalf("program %s instruction %d references forbidden symbol %q (Linux >= 7.4 requirement)",
					name, i, ref)
			}
		}
	}
}
