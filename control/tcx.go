/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"cmp"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/cilium/ebpf"
	ciliumLink "github.com/cilium/ebpf/link"
	"github.com/daeuniverse/dae/common"
	log "github.com/daeuniverse/dae/pkg/logger"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

type tcxRole string

const (
	tcxRoleLanIngress      tcxRole = "lan_ingress"
	tcxRoleLanEgress       tcxRole = "lan_egress"
	tcxRoleWanEgress       tcxRole = "wan_egress"
	tcxRoleDae0Ingress     tcxRole = "dae0_ingress"
	tcxRoleDae0PeerIngress tcxRole = "dae0peer_ingress"
)

type tcxSlotKey struct {
	ifindex int
	role    tcxRole
}

type tcxBinding struct {
	link       ciliumLink.Link
	linkID     ciliumLink.ID
	attachType ebpf.AttachType
	prog       *ebpf.Program
	pinPath    string // non-empty iff currently pinned in bpffs
}

type staleTcxPin struct {
	link ciliumLink.Link
	info *ciliumLink.Info
	path string
}

func tcxPinFilename(role tcxRole, ifindex int, linkID ciliumLink.ID) string {
	return fmt.Sprintf("%s_if%d_id%d", role, ifindex, linkID)
}

func parseTcxPinFilename(name string) (role tcxRole, ifindex int, linkID ciliumLink.ID, ok bool) {
	idIdx := strings.LastIndex(name, "_id")
	if idIdx <= 0 {
		return "", 0, 0, false
	}
	idVal, err := strconv.ParseUint(name[idIdx+3:], 10, 32)
	if err != nil || idVal == 0 {
		return "", 0, 0, false
	}
	prefix := name[:idIdx]
	ifIdx := strings.LastIndex(prefix, "_if")
	if ifIdx <= 0 {
		return "", 0, 0, false
	}
	ifVal, err := strconv.ParseUint(prefix[ifIdx+3:], 10, 31)
	if err != nil || ifVal == 0 {
		return "", 0, 0, false
	}
	r := tcxRole(prefix[:ifIdx])
	switch r {
	case tcxRoleLanIngress, tcxRoleLanEgress, tcxRoleWanEgress, tcxRoleDae0Ingress, tcxRoleDae0PeerIngress:
	default:
		return "", 0, 0, false
	}
	if tcxPinFilename(r, int(ifVal), ciliumLink.ID(idVal)) != name {
		return "", 0, 0, false
	}
	return r, int(ifVal), ciliumLink.ID(idVal), true
}

func isBpffsMounted(dir string) bool {
	var st unix.Statfs_t
	if err := unix.Statfs(dir, &st); err != nil {
		return false
	}
	if uint64(st.Type) != uint64(unix.BPF_FS_MAGIC) {
		return false
	}
	if st.Flags&unix.ST_RDONLY != 0 {
		return false
	}
	return unix.Access(dir, unix.W_OK) == nil
}

func (c *controlPlaneCore) bpffsWritable(dir string) bool {
	if c != nil && c.bpffsMountedFn != nil {
		return c.bpffsMountedFn(dir)
	}
	return isBpffsMounted(dir)
}

func (c *controlPlaneCore) sortStaleTcxPinsLocked() {
	for slot, pins := range c.staleTcxPins {
		if len(pins) < 2 {
			continue
		}
		slices.SortFunc(pins, func(a, b staleTcxPin) int {
			var aid, bid ciliumLink.ID
			if a.info != nil {
				aid = a.info.ID
			}
			if b.info != nil {
				bid = b.info.ID
			}
			return cmp.Compare(aid, bid)
		})
		c.staleTcxPins[slot] = pins
	}
}

// probeTCXSupport probes kernel TCX support without modifying any interface by
// calling AttachTCX on an invalid ifindex (math.MaxInt32). Kernels >= 6.6
// validate TCX + program first and reject the missing device with ENODEV.
func probeTCXSupport(prog *ebpf.Program) (bool, error) {
	if prog == nil {
		return false, nil
	}
	l, err := ciliumLink.AttachTCX(ciliumLink.TCXOptions{
		Interface: math.MaxInt32,
		Program:   prog,
		Attach:    ebpf.AttachTCXIngress,
	})
	if err == nil {
		_ = l.Close()
		return true, nil
	}
	if errors.Is(err, unix.ENODEV) {
		return true, nil
	}
	if errors.Is(err, ciliumLink.ErrNotSupported) || errors.Is(err, unix.EINVAL) || errors.Is(err, unix.EOPNOTSUPP) {
		return false, nil
	}
	return false, err
}

func queryTcxLinkLive(
	ifindex int,
	attachType ebpf.AttachType,
	linkID ciliumLink.ID,
	withNetns func(func() error) error,
) (bool, error) {
	var live bool
	run := func() error {
		for attempt := range 2 {
			res, err := ciliumLink.QueryPrograms(ciliumLink.QueryOptions{
				Target: ifindex,
				Attach: attachType,
			})
			if err != nil {
				if attempt == 0 && errors.Is(err, unix.ENOSPC) {
					continue
				}
				return err
			}
			for _, ap := range res.Programs {
				if id, ok := ap.LinkID(); ok && id == linkID {
					live = true
					return nil
				}
			}
			return nil
		}
		return nil
	}
	var err error
	if withNetns != nil {
		err = withNetns(run)
	} else {
		err = run()
	}
	return live, err
}

func (c *controlPlaneCore) loadStaleTcxPinsLocked() {
	entries, err := os.ReadDir(c.tcxPinDir)
	if err != nil {
		if !os.IsNotExist(err) {
			log.WithError(err).Warnf("Failed to read TCX pin dir %s", c.tcxPinDir)
		}
		return
	}
	if c.staleTcxPins == nil {
		c.staleTcxPins = make(map[tcxSlotKey][]staleTcxPin)
	}
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		fullPath := filepath.Join(c.tcxPinDir, entry.Name())
		role, ifindex, linkID, ok := parseTcxPinFilename(entry.Name())
		if !ok {
			log.Warnf("Removing unrecognized TCX pin file %s", fullPath)
			_ = os.Remove(fullPath)
			continue
		}
		l, err := ciliumLink.LoadPinnedLink(fullPath, nil)
		if err != nil {
			log.WithError(err).Warnf("Removing invalid TCX pin file %s", fullPath)
			_ = os.Remove(fullPath)
			continue
		}
		info, err := l.Info()
		if err != nil || info.Type != ciliumLink.TCXType || info.ID != linkID || info.TCX().Ifindex != uint32(ifindex) {
			_ = l.Unpin()
			_ = l.Close()
			continue
		}
		slot := tcxSlotKey{ifindex: ifindex, role: role}
		c.staleTcxPins[slot] = append(c.staleTcxPins[slot], staleTcxPin{
			link: l,
			info: info,
			path: fullPath,
		})
	}
	c.sortStaleTcxPinsLocked()
}

// configureTCX selects TCX (Linux 6.6+) with automatic fallback to legacy
// clsact when TCX is unsupported or when fail-closed pinning is requested
// without bpffs mounted. On cold start it also loads any stale pinned TCX
// links so they can be taken over atomically or swept after initial binding.
func (c *controlPlaneCore) configureTCX(needPin bool, pinBaseDir string) {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.tcxPinDir = filepath.Join(pinBaseDir, "tcx")
	if c.tcxLinks == nil {
		c.tcxLinks = make(map[tcxSlotKey]*tcxBinding)
	}
	if !c.isReload {
		c.loadStaleTcxPinsLocked()
	}

	if c.bpf == nil || c.bpf.LanIngressL2 == nil {
		c.useTCX = false
		c.pinTcxLinks = false
		return
	}
	supported, err := probeTCXSupport(c.bpf.LanIngressL2)
	if err != nil {
		log.WithError(err).Warn("TCX support probe failed; falling back to clsact")
		c.useTCX = false
		c.pinTcxLinks = false
		return
	}
	if !supported {
		log.Info("Kernel does not support TCX links; using clsact qdisc")
		c.useTCX = false
		c.pinTcxLinks = false
		return
	}
	if needPin {
		if err := os.MkdirAll(c.tcxPinDir, 0755); err != nil {
			log.WithError(err).Warnf("Failed to create TCX pin dir %s; falling back to clsact", c.tcxPinDir)
			c.useTCX = false
			c.pinTcxLinks = false
			return
		}
		if !c.bpffsWritable(c.tcxPinDir) {
			log.Warnf("bpffs is not mounted writable at %s (required to pin TCX links for fail-closed unexpected_exit_behavior); falling back to clsact", c.tcxPinDir)
			c.useTCX = false
			c.pinTcxLinks = false
			return
		}
	}
	c.useTCX = true
	c.pinTcxLinks = needPin
	log.Infof("Using TCX links for TC attachment (pinned=%v)", needPin)
}

func (c *controlPlaneCore) peekStaleTcxPinLocked(slot tcxSlotKey, attachType ebpf.AttachType) (staleTcxPin, bool) {
	for _, p := range c.staleTcxPins[slot] {
		if p.info != nil && ebpf.AttachType(p.info.TCX().AttachType) == attachType {
			return p, true
		}
	}
	return staleTcxPin{}, false
}

func (c *controlPlaneCore) popStaleTcxPinLocked(slot tcxSlotKey, attachType ebpf.AttachType) (staleTcxPin, bool) {
	pins := c.staleTcxPins[slot]
	for i, p := range pins {
		if p.info != nil && ebpf.AttachType(p.info.TCX().AttachType) == attachType {
			c.staleTcxPins[slot] = append(pins[:i], pins[i+1:]...)
			if len(c.staleTcxPins[slot]) == 0 {
				delete(c.staleTcxPins, slot)
			}
			return p, true
		}
	}
	return staleTcxPin{}, false
}

func (c *controlPlaneCore) pinBindingLocked(slot tcxSlotKey, b *tcxBinding) error {
	if b.pinPath != "" {
		return nil
	}
	path := filepath.Join(c.tcxPinDir, tcxPinFilename(slot.role, slot.ifindex, b.linkID))
	if err := b.link.Pin(path); err != nil {
		return err
	}
	b.pinPath = path
	return nil
}

// deleteLegacyClsactHandles removes pre-upgrade dae clsact filters without
// creating a qdisc so TC_ACT_UNSPEC from a TCX link never falls through into a
// stale clsact filter left behind by an older binary.
func deleteLegacyClsactHandles(ifindex int, parent uint32, major, priority uint16, handles []uint16, withNetns func(func() error) error) {
	run := func() error {
		for _, h := range handles {
			_ = netlink.FilterDel(&netlink.BpfFilter{
				FilterAttrs: netlink.FilterAttrs{
					LinkIndex: ifindex,
					Parent:    parent,
					Handle:    netlink.MakeHandle(major, h),
					Protocol:  unix.ETH_P_ALL,
					Priority:  priority,
				},
			})
		}
		return nil
	}
	if withNetns != nil {
		_ = withNetns(run)
	} else {
		_ = run()
	}
}

func (c *controlPlaneCore) reconcileBindingPinLocked(slot tcxSlotKey, b *tcxBinding, ifname string) {
	if c.pinTcxLinks && b.pinPath == "" {
		if err := c.pinBindingLocked(slot, b); err != nil {
			log.WithError(err).Warnf("Failed to pin existing TCX link %s:%s", ifname, slot.role)
		}
	} else if !c.pinTcxLinks && b.pinPath != "" {
		if err := b.link.Unpin(); err != nil && !os.IsNotExist(err) {
			log.WithError(err).Warnf("Failed to unpin existing TCX link %s:%s", ifname, slot.role)
		} else {
			b.pinPath = ""
		}
	}
}

func (c *controlPlaneCore) allTcxLinksMatchPinLocked(wantPin bool) bool {
	for _, b := range c.tcxLinks {
		if (b.pinPath != "") != wantPin {
			return false
		}
	}
	return true
}

func (c *controlPlaneCore) attachTcxLocked(
	ifname string,
	ifindex int,
	role tcxRole,
	attachType ebpf.AttachType,
	prog *ebpf.Program,
	anchor ciliumLink.Anchor,
	withNetns func(func() error) error,
) error {
	if c.tcxLinks == nil {
		c.tcxLinks = make(map[tcxSlotKey]*tcxBinding)
	}
	slot := tcxSlotKey{ifindex: ifindex, role: role}

	// Rebind / OperUp idempotency: reuse live link instead of stacking duplicates.
	if existing, ok := c.tcxLinks[slot]; ok {
		live, err := queryTcxLinkLive(ifindex, attachType, existing.linkID, withNetns)
		if err != nil {
			log.WithError(err).Debugf("QueryPrograms(%s:%s) failed; checking link update", ifname, role)
		}
		if live && existing.prog == prog {
			c.reconcileBindingPinLocked(slot, existing, ifname)
			return nil
		}
		if live || err != nil {
			if uerr := existing.link.Update(prog); uerr == nil {
				existing.prog = prog
				c.reconcileBindingPinLocked(slot, existing, ifname)
				return nil
			} else if !errors.Is(uerr, unix.ENOLINK) {
				log.WithError(uerr).Warnf("TCX link update failed for %s:%s; reattaching", ifname, role)
			}
			_ = existing.link.Detach()
		}
		_ = existing.link.Unpin()
		_ = existing.link.Close()
		delete(c.tcxLinks, slot)
	}

	// Cold-start takeover: atomically update matching stale pinned link in place.
	if !c.isReload {
		if stale, ok := c.popStaleTcxPinLocked(slot, attachType); ok {
			if err := stale.link.Update(prog); err == nil {
				b := &tcxBinding{
					link:       stale.link,
					linkID:     stale.info.ID,
					attachType: attachType,
					prog:       prog,
					pinPath:    stale.path,
				}
				if !c.pinTcxLinks {
					if uerr := stale.link.Unpin(); uerr != nil {
						log.WithError(uerr).Warnf("Failed to unpin reclaimed TCX link %s", stale.path)
					} else {
						b.pinPath = ""
					}
				}
				c.tcxLinks[slot] = b
				return nil
			} else {
				log.WithError(err).Debugf("Stale TCX link update failed for %s:%s; replacing", ifname, role)
				_ = stale.link.Detach()
				_ = stale.link.Unpin()
				_ = stale.link.Close()
			}
		}
	}

	var attached ciliumLink.Link
	doAttach := func() error {
		var err error
		attached, err = ciliumLink.AttachTCX(ciliumLink.TCXOptions{
			Interface: ifindex,
			Program:   prog,
			Attach:    attachType,
			Anchor:    anchor,
		})
		return err
	}
	var err error
	if withNetns != nil {
		err = withNetns(doAttach)
	} else {
		err = doAttach()
	}
	if err != nil {
		return common.Errf("cannot attach TCX link %v:%v: %w", ifname, role, err)
	}
	info, err := attached.Info()
	if err != nil {
		_ = attached.Detach()
		_ = attached.Close()
		return common.Errf("query TCX link info %v:%v: %w", ifname, role, err)
	}
	b := &tcxBinding{
		link:       attached,
		linkID:     info.ID,
		attachType: attachType,
		prog:       prog,
	}
	if c.pinTcxLinks {
		if err := c.pinBindingLocked(slot, b); err != nil {
			_ = attached.Detach()
			_ = attached.Close()
			return common.Errf("pin TCX link %v:%v: %w", ifname, role, err)
		}
	}
	c.tcxLinks[slot] = b
	return nil
}

func (c *controlPlaneCore) detachTcxForIfindex(ifindex int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.tcxLinks) == 0 {
		return
	}
	for slot, b := range c.tcxLinks {
		if slot.ifindex != ifindex {
			continue
		}
		_ = b.link.Unpin()
		_ = b.link.Close()
		delete(c.tcxLinks, slot)
	}
}

// sweepStaleTcxPins detaches, unpins, and closes any stale pinned TCX links
// that were not reclaimed during startup (e.g. removed interfaces, recreated
// daens links, or startups that fell back to clsact).
func (c *controlPlaneCore) sweepStaleTcxPins() {
	c.mu.Lock()
	stale := c.staleTcxPins
	c.staleTcxPins = nil
	c.mu.Unlock()
	for _, pins := range stale {
		for _, p := range pins {
			_ = p.link.Detach()
			_ = p.link.Unpin()
			_ = p.link.Close()
		}
	}
}

func (c *controlPlaneCore) PinTcxLinksEnabled() bool {
	if c == nil {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.pinTcxLinks
}

// SetPinTcxLinks switches bpffs pinning of live TCX links transactionally when
// global.unexpected_exit_behavior changes at runtime via UpdateGlobal.
func (c *controlPlaneCore) SetPinTcxLinks(wantPin bool) error {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.useTCX {
		return nil
	}
	if c.pinTcxLinks == wantPin && c.allTcxLinksMatchPinLocked(wantPin) {
		return nil
	}
	if wantPin {
		if err := os.MkdirAll(c.tcxPinDir, 0755); err != nil {
			return fmt.Errorf("create TCX pin dir %s: %w", c.tcxPinDir, err)
		}
		if !c.bpffsWritable(c.tcxPinDir) {
			return fmt.Errorf("bpffs not mounted writable at %s; mount bpffs or restart with clsact for fail-closed unexpected_exit_behavior", c.tcxPinDir)
		}
		var newlyPinned []*tcxBinding
		for slot, b := range c.tcxLinks {
			if b.pinPath != "" {
				continue
			}
			if err := c.pinBindingLocked(slot, b); err != nil {
				for _, nb := range newlyPinned {
					if uerr := nb.link.Unpin(); uerr != nil && !os.IsNotExist(uerr) {
						log.WithError(uerr).Warnf("Failed to unpin newly pinned TCX link %s during rollback", nb.pinPath)
					} else {
						nb.pinPath = ""
					}
				}
				return fmt.Errorf("pin TCX link %s:%d: %w", slot.role, slot.ifindex, err)
			}
			newlyPinned = append(newlyPinned, b)
		}
		c.pinTcxLinks = true
		return nil
	}

	var combined error
	for _, b := range c.tcxLinks {
		if b.pinPath == "" {
			continue
		}
		if err := b.link.Unpin(); err != nil && !os.IsNotExist(err) {
			combined = errors.Join(combined, err)
			continue
		}
		b.pinPath = ""
	}
	if combined == nil {
		c.pinTcxLinks = false
	}
	return combined
}

func (c *controlPlaneCore) closeTcxLinksLocked() error {
	var err error
	pending := c.tcxLinks
	c.tcxLinks = nil
	for slot, b := range pending {
		if uerr := b.link.Unpin(); uerr != nil && !os.IsNotExist(uerr) {
			err = errors.Join(err, fmt.Errorf("unpin TCX link %s:%d: %w", slot.role, slot.ifindex, uerr))
		}
		_ = b.link.Detach()
		if cerr := b.link.Close(); cerr != nil {
			err = errors.Join(err, fmt.Errorf("close TCX link %s:%d: %w", slot.role, slot.ifindex, cerr))
		}
	}
	// Close any unconsumed stale pin FDs (without detaching/unpinning) if
	// startup failed before sweepStaleTcxPins ran.
	stale := c.staleTcxPins
	c.staleTcxPins = nil
	for _, pins := range stale {
		for _, p := range pins {
			_ = p.link.Close()
		}
	}
	return err
}
