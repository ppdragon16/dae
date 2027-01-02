/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package tests

import (
	"bytes"
	"errors"
	"fmt"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/rlimit"
	"github.com/daeuniverse/dae/common/consts"
	"github.com/vishvananda/netlink/nl"
	"golang.org/x/sys/unix"
)

//go:generate go run -mod=mod github.com/cilium/ebpf/cmd/bpf2go -cc "$BPF_CLANG" "$BPF_STRIP_FLAG" -cflags "$BPF_CFLAGS" -target "$BPF_TARGET" bpftest ./bpf_test.c -- -I../headers -I.

type programSet struct {
	id     string
	pktgen *ebpf.Program
	setup  *ebpf.Program
	check  *ebpf.Program
}

func runBpfProgram(prog *ebpf.Program, data, ctx []byte) (statusCode uint32, dataOut, ctxOut []byte, err error) {
	dataOut = make([]byte, len(data))
	if len(dataOut) > 0 {
		// See comments at https://github.com/cilium/ebpf/blob/20c4d8896bdde990ce6b80d59a4262aa3ccb891d/prog.go#L563-L567
		dataOut = make([]byte, len(data)+256+2)
	}
	ctxOut = make([]byte, len(ctx))
	opts := &ebpf.RunOptions{
		Data:       data,
		DataOut:    dataOut,
		Context:    ctx,
		ContextOut: ctxOut,
		Repeat:     1,
	}
	ret, err := prog.Run(opts)
	return ret, opts.DataOut, ctxOut, err
}

func TestBpftestProgramTriplets(t *testing.T) {
	spec, err := loadBpftest()
	if err != nil {
		t.Fatalf("loadBpftest: %v", err)
	}
	pktgens := make(map[string]struct{})
	setups := make(map[string]struct{})
	checks := make(map[string]struct{})
	for name := range spec.Programs {
		switch {
		case strings.HasPrefix(name, "testpktgen_"):
			pktgens[strings.TrimPrefix(name, "testpktgen_")] = struct{}{}
		case strings.HasPrefix(name, "testsetup_"):
			setups[strings.TrimPrefix(name, "testsetup_")] = struct{}{}
		case strings.HasPrefix(name, "testcheck_"):
			checks[strings.TrimPrefix(name, "testcheck_")] = struct{}{}
		}
	}
	if len(setups) == 0 {
		t.Fatal("compiled bpftest spec contains no testsetup_* programs")
	}
	diff := func(a, b map[string]struct{}) []string {
		var out []string
		for k := range a {
			if _, ok := b[k]; !ok {
				out = append(out, k)
			}
		}
		sort.Strings(out)
		return out
	}
	if missing := diff(setups, pktgens); len(missing) > 0 {
		t.Errorf("testsetup_* missing matching testpktgen_*: %v", missing)
	}
	if missing := diff(setups, checks); len(missing) > 0 {
		t.Errorf("testsetup_* missing matching testcheck_*: %v", missing)
	}
	if orphans := diff(pktgens, setups); len(orphans) > 0 {
		t.Errorf("orphan testpktgen_* without matching testsetup_*: %v", orphans)
	}
	if orphans := diff(checks, setups); len(orphans) > 0 {
		t.Errorf("orphan testcheck_* without matching testsetup_*: %v", orphans)
	}
}

func collectPrograms(t *testing.T) (progset []programSet, cleanup func(), err error) {
	if err = rlimit.RemoveMemlock(); err != nil {
		t.Fatalf("Failed to raise memlock rlimit: %v", err)
	}
	obj := &bpftestObjects{}
	if err = loadBpftestObjects(obj, nil); err != nil {
		verifierLog := ""
		if ve, ok := errors.AsType[*ebpf.VerifierError](err); ok {
			verifierLog = fmt.Sprintf("Verifier error: %+v\n", ve)
		}

		t.Fatalf("Failed to load objects: %s\n%+v", verifierLog, err)

		return nil, nil, err
	}
	cleanup = func() { _ = obj.Close() }

	if err = obj.LpmArrayMap.Update(uint32(0), obj.UnusedLpmType, ebpf.UpdateAny); err != nil {
		cleanup()
		t.Fatalf("Failed to update LpmArrayMap: %s", err)
		return nil, nil, err
	}
	slotLen := obj.RoutingMap.MaxEntries() / consts.RoutingEpochSlots
	if err = obj.LpmArrayMap.Update(slotLen+1, obj.UnusedLpmType, ebpf.UpdateAny); err != nil {
		cleanup()
		t.Fatalf("Failed to update LpmArrayMap slot 1 index 1: %s", err)
		return nil, nil, err
	}

	v := reflect.ValueOf(obj.bpftestPrograms)
	typeOfV := v.Type()
	for i := 0; i < v.NumField(); i++ {
		progname := typeOfV.Field(i).Name
		if strings.HasPrefix(progname, "Testsetup") {
			progid := strings.TrimPrefix(progname, "Testsetup")
			pktgenField := v.FieldByName("Testpktgen" + progid)
			if !pktgenField.IsValid() {
				cleanup()
				t.Fatalf("missing Testpktgen%s program for Testsetup%s", progid, progid)
			}
			checkField := v.FieldByName("Testcheck" + progid)
			if !checkField.IsValid() {
				cleanup()
				t.Fatalf("missing Testcheck%s program for Testsetup%s", progid, progid)
			}
			progset = append(progset, programSet{
				id:     progid,
				pktgen: pktgenField.Interface().(*ebpf.Program),
				setup:  v.Field(i).Interface().(*ebpf.Program),
				check:  checkField.Interface().(*ebpf.Program),
			})
		}
	}
	return progset, cleanup, nil
}

func consumeBpfDebugLog(t *testing.T) {
	readBpfDebugLog(t)
}

func printBpfDebugLog(t *testing.T) {
	fmt.Print(readBpfDebugLog(t))
}

func readBpfDebugLog(t *testing.T) string {
	const maxBytes = 64 * 1024
	fd, err := unix.Open("/sys/kernel/tracing/trace_pipe", unix.O_RDONLY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			return ""
		}
		t.Fatalf("Failed to open trace_pipe: %v", err)
	}
	defer unix.Close(fd)

	var out bytes.Buffer
	var buf [4096]byte
	for out.Len() < maxBytes {
		rem := maxBytes - out.Len()
		chunk := buf[:]
		if rem < len(chunk) {
			chunk = buf[:rem]
		}
		n, err := unix.Read(fd, chunk)
		if n > 0 {
			out.Write(chunk[:n])
		}
		if err != nil {
			if errors.Is(err, unix.EINTR) {
				continue
			}
			if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EWOULDBLOCK) {
				break
			}
			t.Fatalf("Failed to read from trace_pipe: %v", err)
		}
		if n == 0 {
			break
		}
	}

	return out.String()
}

func Test(t *testing.T) {
	progsets, cleanup, err := collectPrograms(t)
	if err != nil {
		t.Fatalf("error while collecting programs: %s", err)
	}
	defer cleanup()

	consumeBpfDebugLog(t)

	for _, progset := range progsets {
		t.Run(progset.id, func(t *testing.T) {
			defer consumeBpfDebugLog(t)
			// create ctx with the max allowed size(4k - head room - tailroom)
			data := make([]byte, 4096-256-320)

			// sizeof(struct __sk_buff) < 256, let's make it 256
			ctx := make([]byte, 256)

			statusCode, data, ctx, err := runBpfProgram(progset.pktgen, data, ctx)
			if err != nil {
				t.Fatalf("error while running pktgen prog: %s", err)
			}
			if statusCode != 0 {
				printBpfDebugLog(t)
				t.Fatalf("error while running pktgen program: unexpected status code: %d", statusCode)
			}

			statusCode, data, ctx, err = runBpfProgram(progset.setup, data, ctx)
			if err != nil {
				printBpfDebugLog(t)
				t.Fatalf("error while running setup prog: %s", err)
			}

			status := make([]byte, 4)
			nl.NativeEndian().PutUint32(status, statusCode)
			data = append(status, data...)

			statusCode, _, _, err = runBpfProgram(progset.check, data, ctx)
			if err != nil {
				t.Fatalf("error while running check program: %+v", err)
			}
			if statusCode != 0 {
				printBpfDebugLog(t)
				t.Fatalf("error while running check program: unexpected status code: %d", statusCode)
			}
		})
	}
}
