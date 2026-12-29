/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package trace

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"slices"
	"syscall"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/daeuniverse/dae/common/consts"
	internal "github.com/daeuniverse/dae/pkg/ebpf_internal"
	log "github.com/daeuniverse/dae/pkg/logger"
)

//go:generate go run -mod=mod github.com/cilium/ebpf/cmd/bpf2go -cc "$BPF_CLANG" "$BPF_STRIP_FLAG" -cflags "$BPF_CFLAGS" -target "$BPF_TRACE_TARGET" -type event bpf kern/trace.c -- -I./headers

func StartTrace(ctx context.Context, ipVersion int, l4ProtoNo uint16, port int, dropOnly bool, outputFile string) (err error) {
	kernelVersion, err := internal.KernelVersion()
	if err != nil {
		return fmt.Errorf("failed to get kernel version: %w", err)
	}
	if requirement := consts.HelperBpfGetFuncIpVersionFeatureVersion; kernelVersion.Less(requirement) {
		return fmt.Errorf("your kernel version %v does not support bpf_get_func_ip; expect >=%v; upgrade your kernel and try again",
			kernelVersion.String(),
			requirement.String())
	}
	objs, err := rewriteAndLoadBpf(ipVersion, l4ProtoNo, port)
	if err != nil {
		return
	}
	defer objs.Close()

	targets, kfreeSkbReasons, err := searchAvailableTargets()
	if err != nil {
		return
	}

	links, err := attachBpfToTargets(objs, targets)
	if err != nil {
		return
	}
	defer func() {
		i := 0
		fmt.Printf("\n")
		for _, link := range links {
			i++
			fmt.Printf("detaching kprobes: %04d/%04d\r", i, len(links))
			link.Close()
		}
		fmt.Printf("\n")
	}()

	fmt.Printf("\nstart tracing\n")
	if err = handleEvents(ctx, objs, outputFile, kfreeSkbReasons, dropOnly); err != nil {
		return
	}
	return
}

func rewriteAndLoadBpf(ipVersion int, l4ProtoNo uint16, port int) (_ *bpfObjects, err error) {
	spec, err := loadBpf()
	if err != nil {
		return nil, fmt.Errorf("failed to load BPF: %+v", err)
	}
	if err := internal.RewriteConstants(spec, map[string]any{
		"tracing_cfg": struct {
			port      uint16
			l4Proto   uint16
			ipVersion uint8
			pad       uint8
		}{
			port:      Htons(uint16(port)),
			l4Proto:   uint16(l4ProtoNo),
			ipVersion: uint8(ipVersion),
			pad:       0,
		},
	}); err != nil {
		return nil, fmt.Errorf("failed to rewrite constants: %+v", err)
	}
	var opts ebpf.CollectionOptions
	opts.Programs.LogLevel = ebpf.LogLevelInstruction
	objs := bpfObjects{}
	if err := spec.LoadAndAssign(&objs, &opts); err != nil {
		verifierLog := ""
		if ve, ok := errors.AsType[*ebpf.VerifierError](err); ok {
			verifierLog = fmt.Sprintf("Verifier error: %+v\n", ve)
		}
		return nil, fmt.Errorf("failed to load BPF: %+v\n%s", err, verifierLog)
	}

	return &objs, nil
}

func searchAvailableTargets() (targets map[string]int, kfreeSkbReasons map[uint64]string, err error) {
	targets = map[string]int{}

	btfSpec, err := btf.LoadKernelSpec()
	if err != nil {
		return nil, nil, fmt.Errorf("failed to load kernel BTF: %+v", err)
	}

	if kfreeSkbReasons, err = getKFreeSKBReasons(btfSpec); err != nil {
		return
	}

	for typ, err := range btfSpec.All() {
		if err != nil {
			continue
		}
		fn, ok := typ.(*btf.Func)
		if !ok {
			continue
		}

		fnName := string(fn.Name)

		fnProto := fn.Type.(*btf.FuncProto)
		for idx, p := range fnProto.Params {
			pos := idx + 1
			if pos > 5 {
				break
			}
			if ptr, ok := p.Type.(*btf.Pointer); ok {
				if strct, ok := ptr.Target.(*btf.Struct); ok && strct.Name == "sk_buff" {
					targets[fnName] = pos
					break
				}
			}
		}
	}

	return targets, kfreeSkbReasons, nil
}

func getKFreeSKBReasons(spec *btf.Spec) (map[uint64]string, error) {
	if _, err := spec.AnyTypeByName("kfree_skb_reason"); err != nil {
		// Kernel is too old to have kfree_skb_reason
		return nil, nil
	}

	var dropReasonsEnum *btf.Enum
	if err := spec.TypeByName("skb_drop_reason", &dropReasonsEnum); err != nil {
		return nil, fmt.Errorf("failed to find 'skb_drop_reason' enum: %v", err)
	}

	ret := map[uint64]string{}
	for _, val := range dropReasonsEnum.Values {
		ret[uint64(val.Value)] = val.Name

	}

	return ret, nil
}

func attachBpfToTargets(objs *bpfObjects, targets map[string]int) (links []link.Link, err error) {
	kp, err := link.Kprobe("kfree_skbmem", objs.KprobeSkbLifetimeTermination, nil)
	if err != nil {
		log.Warnf("failed to attach kprobe to kfree_skbmem: %+v\n", err)
	}

	i := 0
	for fn, pos := range targets {
		i++
		fmt.Printf("attaching kprobes: %04d/%04d\r", i, len(targets))
		var kp link.Link
		switch pos {
		case 1:
			kp, err = link.Kprobe(fn, objs.KprobeSkb1, nil)
		case 2:
			kp, err = link.Kprobe(fn, objs.KprobeSkb2, nil)
		case 3:
			kp, err = link.Kprobe(fn, objs.KprobeSkb3, nil)
		case 4:
			kp, err = link.Kprobe(fn, objs.KprobeSkb4, nil)
		case 5:
			kp, err = link.Kprobe(fn, objs.KprobeSkb5, nil)
		}
		if err != nil {
			log.Debugf("failed to attach kprobe to %s: %+v\n", fn, err)
			continue
		}
		links = append(links, kp)
	}
	if len(links) == 0 {
		if kp != nil {
			kp.Close()
		}
		return nil, fmt.Errorf("failed to attach kprobes to any target")
	}
	if kp != nil {
		links = append(links, kp)
	}
	return links, nil
}

type traceEvent struct {
	Pc          uint64
	Skb         uint64
	SecondParam uint64
	Mark        uint32
	Netns       uint32
	Ifindex     uint32
	Pid         uint32
	Ifname      [16]uint8
	Pname       [32]uint8
	Saddr       [16]byte
	Daddr       [16]byte
	Sport       uint16
	Dport       uint16
	L3Proto     uint16
	L4Proto     uint8
	TcpFlags    uint8
	PayloadLen  uint16
}

const traceEventSize = 130

// decodeTraceEvent decodes raw ringbuf sample bytes into event without reflection.
func decodeTraceEvent(raw []byte, event *traceEvent) bool {
	if len(raw) < traceEventSize {
		return false
	}
	event.Pc = binary.NativeEndian.Uint64(raw[0:8])
	event.Skb = binary.NativeEndian.Uint64(raw[8:16])
	event.SecondParam = binary.NativeEndian.Uint64(raw[16:24])
	event.Mark = binary.NativeEndian.Uint32(raw[24:28])
	event.Netns = binary.NativeEndian.Uint32(raw[28:32])
	event.Ifindex = binary.NativeEndian.Uint32(raw[32:36])
	event.Pid = binary.NativeEndian.Uint32(raw[36:40])
	copy(event.Ifname[:], raw[40:56])
	copy(event.Pname[:], raw[56:88])
	copy(event.Saddr[:], raw[88:104])
	copy(event.Daddr[:], raw[104:120])
	event.Sport = binary.NativeEndian.Uint16(raw[120:122])
	event.Dport = binary.NativeEndian.Uint16(raw[122:124])
	event.L3Proto = binary.NativeEndian.Uint16(raw[124:126])
	event.L4Proto = raw[126]
	event.TcpFlags = raw[127]
	event.PayloadLen = binary.NativeEndian.Uint16(raw[128:130])
	return true
}

func handleEvents(ctx context.Context, objs *bpfObjects, outputFile string, kfreeSkbReasons map[uint64]string, dropOnly bool) (err error) {
	file, err := os.Create(outputFile)
	if err != nil {
		return
	}
	defer file.Close()

	writer := bufio.NewWriterSize(file, 32<<10)
	defer writer.Flush()

	eventsReader, err := ringbuf.NewReader(objs.Events)
	if err != nil {
		return fmt.Errorf("failed to create ringbuf reader: %+v", err)
	}
	defer eventsReader.Close()

	go func() {
		<-ctx.Done()
		eventsReader.Close()
	}()

	const (
		maxTrackedSkbs  = 4096
		maxEventsPerSkb = 256
	)

	type skbTrack struct {
		gen    uint64
		events []traceEvent
		syms   []string
	}
	type skbOrderEntry struct {
		skb uint64
		gen uint64
	}

	skbs := make(map[uint64]*skbTrack)
	var skbOrder []skbOrderEntry
	skbOrderHead := 0
	var nextGen uint64

	for {
		rec, err := eventsReader.Read()
		if err != nil {
			if errors.Is(err, ringbuf.ErrClosed) {
				return nil
			}
			log.Debugf("failed to read ringbuf: %+v", err)
			continue
		}

		var event traceEvent
		if !decodeTraceEvent(rec.RawSample, &event) {
			log.Debugf("failed to parse ringbuf event: short sample (%d bytes)", len(rec.RawSample))
			continue
		}

		track, exists := skbs[event.Skb]
		if !exists {
			// Bound in-flight SKB map in case termination events were dropped,
			// matching generation so a reused sk_buff slab address is never
			// evicted by a stale queue entry.
			for len(skbs) >= maxTrackedSkbs && skbOrderHead < len(skbOrder) {
				oldest := skbOrder[skbOrderHead]
				skbOrderHead++
				if cur, ok := skbs[oldest.skb]; ok && cur.gen == oldest.gen {
					delete(skbs, oldest.skb)
				}
			}
			for skbOrderHead < len(skbOrder) {
				head := skbOrder[skbOrderHead]
				if cur, ok := skbs[head.skb]; ok && cur.gen == head.gen {
					break
				}
				skbOrderHead++
			}
			if skbOrderHead > 1024 && skbOrderHead*2 >= len(skbOrder) {
				n := copy(skbOrder, skbOrder[skbOrderHead:])
				skbOrder = skbOrder[:n]
				skbOrderHead = 0
			}
			nextGen++
			track = &skbTrack{gen: nextGen}
			skbs[event.Skb] = track
			skbOrder = append(skbOrder, skbOrderEntry{skb: event.Skb, gen: nextGen})
		}

		sym := NearestSymbol(event.Pc)
		if len(track.events) < maxEventsPerSkb {
			track.events = append(track.events, event)
			track.syms = append(track.syms, sym.Name)
		}

		switch sym.Name {
		case "__kfree_skb", "kfree_skbmem":
			// most skb end in the call of kfree_skbmem
			if !dropOnly || slices.Contains(track.syms, "kfree_skb_reason") {
				// trace dropOnly with drop reason or all skb
				for i, skb_ev := range track.events {
					fmt.Fprintf(writer, "%x mark=%x netns=%010d if=%d(%s) proc=%d(%s) ", skb_ev.Skb, skb_ev.Mark, skb_ev.Netns, skb_ev.Ifindex, TrimNull(string(skb_ev.Ifname[:])), skb_ev.Pid, TrimNull(string(skb_ev.Pname[:])))
					if skb_ev.L3Proto == syscall.ETH_P_IP {
						fmt.Fprintf(writer, "%s:%d > %s:%d ", net.IP(skb_ev.Saddr[:4]).String(), Ntohs(skb_ev.Sport), net.IP(skb_ev.Daddr[:4]).String(), Ntohs(skb_ev.Dport))
					} else {
						fmt.Fprintf(writer, "[%s]:%d > [%s]:%d ", net.IP(skb_ev.Saddr[:]).String(), Ntohs(skb_ev.Sport), net.IP(skb_ev.Daddr[:]).String(), Ntohs(skb_ev.Dport))
					}
					if skb_ev.L4Proto == syscall.IPPROTO_TCP {
						fmt.Fprintf(writer, "tcp_flags=%s ", TcpFlags(skb_ev.TcpFlags))
					}
					fmt.Fprintf(writer, "payload_len=%d ", skb_ev.PayloadLen)
					symName := track.syms[i]
					fmt.Fprintf(writer, "%s", symName)
					if symName == "kfree_skb_reason" {
						fmt.Fprintf(writer, "(%s)", kfreeSkbReasons[skb_ev.SecondParam])
					}
					_ = writer.WriteByte('\n')
				}
				if writer.Buffered() >= 16<<10 {
					_ = writer.Flush()
				}
			}
			delete(skbs, event.Skb)
		}
	}
}
