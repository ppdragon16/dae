package control

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/daeuniverse/dae/common"
	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/component/outbound"
	"github.com/daeuniverse/dae/component/outbound/dialer"
	"github.com/daeuniverse/dae/config"
	"github.com/daeuniverse/dae/pkg/config_parser"
	D "github.com/daeuniverse/outbound/dialer"
)

func layoutGroups(names ...string) []*outbound.DialerGroup {
	groups := []*outbound.DialerGroup{
		{Name: consts.OutboundDirect.String()},
		{Name: consts.OutboundBlock.String()},
	}
	for _, n := range names {
		groups = append(groups, &outbound.DialerGroup{Name: n})
	}
	return groups
}

func cfgGroups(names ...string) []config.Group {
	out := make([]config.Group, 0, len(names))
	for _, n := range names {
		out = append(out, config.Group{Name: n})
	}
	return out
}

func TestPlanOutboundLayoutKeepsIDsAcrossReorder(t *testing.T) {
	old := layoutGroups("a", "b", "c")
	layout, err := planOutboundLayout(old, nil, nil, cfgGroups("c", "a", "b"))
	if err != nil {
		t.Fatal(err)
	}
	if layout.groupSetChanged {
		t.Fatal("reorder must not be treated as a group-set change")
	}
	if layout.ids["a"] != 2 || layout.ids["b"] != 3 || layout.ids["c"] != 4 {
		t.Fatalf("ids changed on reorder: %+v", layout.ids)
	}
	wantOrder := []consts.OutboundIndex{0, 1, 4, 2, 3}
	for i, want := range wantOrder {
		if layout.order[i] != want {
			t.Fatalf("order = %v, want %v", layout.order, wantOrder)
		}
	}
	if len(layout.removed) != 0 {
		t.Fatalf("removed = %v, want none", layout.removed)
	}
}

func TestPlanOutboundLayoutAddRemoveAndSlotReuse(t *testing.T) {
	// Start with a=2, b=3. Remove b and add c: c must get a fresh id (4), not b's
	// stale id 3, because b's kernel entries are only swept after this update.
	layout, err := planOutboundLayout(layoutGroups("a", "b"), nil, nil, cfgGroups("a", "c"))
	if err != nil {
		t.Fatal(err)
	}
	if !layout.groupSetChanged {
		t.Fatal("add/remove must flag a group-set change")
	}
	if layout.ids["a"] != 2 || layout.ids["c"] != 4 {
		t.Fatalf("ids = %+v, want a=2 c=4", layout.ids)
	}
	if len(layout.removed) != 1 || layout.removed[0] != 3 {
		t.Fatalf("removed = %v, want [3]", layout.removed)
	}

	// Next update: the table now has a=2, c=4 and slot 3 is free. A new group d
	// may reuse 3, after the previous removal swept it.
	next := []*outbound.DialerGroup{
		{Name: consts.OutboundDirect.String()},
		{Name: consts.OutboundBlock.String()},
		{Name: "a"},
		nil,
		{Name: "c"},
	}
	layout2, err := planOutboundLayout(next, nil, nil, cfgGroups("a", "c", "d"))
	if err != nil {
		t.Fatal(err)
	}
	if layout2.ids["d"] != 3 {
		t.Fatalf("d id = %v, want 3 (freed slot)", layout2.ids["d"])
	}
	if len(layout2.removed) != 0 {
		t.Fatalf("removed = %v, want none", layout2.removed)
	}
}

func TestPlanOutboundLayoutRenameWithChangedDefinitionAllocatesNewID(t *testing.T) {
	oldCfg := cfgGroups("a")
	oldCfg[0].Redirect = "direct"
	newCfg := cfgGroups("b")
	newCfg[0].Redirect = "block"
	oldDefs := map[string]uint64{"a": groupDefinitionHash(oldCfg[0])}
	layout, err := planOutboundLayout(layoutGroups("a"), nil, oldDefs, newCfg)
	if err != nil {
		t.Fatal(err)
	}
	if !layout.groupSetChanged {
		t.Fatal("rename must flag a group-set change")
	}
	// Renaming while changing the definition is delete+add, so b gets a fresh id.
	if layout.ids["b"] != 3 {
		t.Fatalf("b id = %v, want 3", layout.ids["b"])
	}
	if len(layout.removed) != 1 || layout.removed[0] != 2 {
		t.Fatalf("removed = %v, want [2]", layout.removed)
	}
}

func TestPlanOutboundLayoutPureRenameKeepsID(t *testing.T) {
	oldCfg := cfgGroups("a", "b")
	newCfg := cfgGroups("c", "b")
	oldDefs := map[string]uint64{
		"a": groupDefinitionHash(oldCfg[0]),
		"b": groupDefinitionHash(oldCfg[1]),
	}
	layout, err := planOutboundLayout(layoutGroups("a", "b"), nil, oldDefs, newCfg)
	if err != nil {
		t.Fatal(err)
	}
	if !layout.groupSetChanged {
		t.Fatal("rename must still flag a group-set change (routing/DNS names changed)")
	}
	if layout.ids["c"] != 2 || layout.ids["b"] != 3 {
		t.Fatalf("ids = %+v, want c=2 (renamed a) b=3", layout.ids)
	}
	if len(layout.removed) != 0 {
		t.Fatalf("removed = %v, want none for a pure rename", layout.removed)
	}
}

func TestPlanOutboundLayoutPureRedirectRenameKeepsID(t *testing.T) {
	oldCfg := cfgGroups("r1")
	oldCfg[0].Redirect = "direct"
	newCfg := cfgGroups("r2")
	newCfg[0].Redirect = "direct"
	oldDefs := map[string]uint64{"r1": groupDefinitionHash(oldCfg[0])}
	layout, err := planOutboundLayout(layoutGroups("r1"), nil, oldDefs, newCfg)
	if err != nil {
		t.Fatal(err)
	}
	if layout.ids["r2"] != 2 || len(layout.removed) != 0 {
		t.Fatalf("redirect rename: ids=%+v removed=%v, want r2=2 and no removal", layout.ids, layout.removed)
	}
}

func TestGroupDefinitionHashIgnoresName(t *testing.T) {
	g1 := config.Group{Name: "a", Redirect: "direct"}
	g2 := config.Group{Name: "b", Redirect: "direct"}
	if groupDefinitionHash(g1) != groupDefinitionHash(g2) {
		t.Fatal("definition hash should ignore the group name")
	}
	g2.Redirect = "block"
	if groupDefinitionHash(g1) == groupDefinitionHash(g2) {
		t.Fatal("definition hash should distinguish different definitions")
	}
}

func TestPlanOutboundLayoutRejectsBadNamesAndRedirect(t *testing.T) {
	if _, err := planOutboundLayout(layoutGroups("a"), nil, nil, cfgGroups("a", "a")); err == nil {
		t.Fatal("duplicate group name accepted")
	}
	if _, err := planOutboundLayout(layoutGroups("a"), nil, nil, cfgGroups(consts.OutboundDirect.String())); err == nil {
		t.Fatal("reserved group name accepted")
	}
	bad := cfgGroups("a")
	bad[0].Redirect = "missing"
	if _, err := planOutboundLayout(layoutGroups("a"), nil, nil, bad); err == nil {
		t.Fatal("unknown redirect target accepted")
	}
}

func mustParseGroups(t *testing.T, text string) []config.Group {
	t.Helper()
	sections, err := config_parser.Parse(text)
	if err != nil {
		t.Fatalf("parse group config: %v", err)
	}
	var groups []config.Group
	for _, sec := range sections {
		if sec.Name != "group" {
			continue
		}
		if err := config.SectionParser(reflect.ValueOf(&groups), sec); err != nil {
			t.Fatalf("SectionParser group: %v", err)
		}
	}
	return groups
}

type topoTestFixture struct {
	c       *ControlPlane
	option  *dialer.GlobalOption
	oldGrps []*outbound.DialerGroup
	oldCfg  []config.Group
	links   map[string][]string
}

func newTopoFixture(t *testing.T, groupText string, links map[string][]string) *topoTestFixture {
	t.Helper()
	common.InitMetrics()
	runtimeStore := &runtimeConfigStore{}
	option := dialer.NewGlobalOption(&config.GlobalTrimmed{})
	option.CheckOptionsProvider = &globalCheckOptionsProvider{store: runtimeStore}
	directD := dialer.NewDialer(&raceStubProxy{}, option, &dialer.Property{Property: D.Property{Name: "direct"}}, false)
	blockD := dialer.NewDialer(&raceStubProxy{}, option, &dialer.Property{Property: D.Property{Name: "block"}}, false)
	directG := outbound.NewDialerGroup(option, "direct", []*dialer.Dialer{directD}, []*dialer.Annotation{{}},
		dialer.DialerSelectionPolicy{Policy: consts.DialerSelectionPolicy_Fixed}, nil)
	blockG := outbound.NewDialerGroup(option, "block", []*dialer.Dialer{blockD}, []*dialer.Annotation{{}},
		dialer.DialerSelectionPolicy{Policy: consts.DialerSelectionPolicy_Fixed}, nil)

	oldCfg := mustParseGroups(t, groupText)
	oldSet := outbound.NewDialerSetFromLinks(option, links)
	oldGrps := []*outbound.DialerGroup{directG, blockG}
	hashes := make(map[string]uint64, len(oldCfg))
	for _, cfg := range oldCfg {
		members, err := buildOutboundGroupMembers(cfg, oldSet, option, directD, nil)
		if err != nil {
			t.Fatalf("old group %q: %v", cfg.Name, err)
		}
		g := outbound.NewDialerGroup(members.option, cfg.Name, members.dialers, members.annotations, members.policy, nil)
		if !members.redirect {
			g.SetAnnotationLines(ownerLineMap(members.dialers, members.ownerLineByProperty))
		}
		oldGrps = append(oldGrps, g)
		hashes[cfg.Name] = groupDefinitionHash(cfg)
	}
	// A canceled context makes the alive-change callback return immediately, so
	// new-group construction in the test never touches a real BPF map.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	c := &ControlPlane{
		core:           &controlPlaneCore{closed: ctx},
		groupDefHashes: hashes,
		config:         &config.ConfigTrimmed{Global: &config.GlobalTrimmed{}},
		runtimeStore:   runtimeStore,
		resolvedLinks:  oldSet.SelectedLinks(),
	}
	c.outbounds.Store(testOutboundTable(oldGrps))
	return &topoTestFixture{c: c, option: option, oldGrps: oldGrps, oldCfg: oldCfg, links: links}
}

func TestPrepareAndApplyReuseGroupAndDialers(t *testing.T) {
	links := map[string][]string{"sub": {"socks5://127.0.0.1:1081"}}
	text := `group {
  mix {
    filter: subtag(sub)
    policy: min_moving_avg
  }
}`
	f := newTopoFixture(t, text, links)
	oldGroup := f.oldGrps[2]
	oldDialer := oldGroup.Dialers[0]

	newCfg := mustParseGroups(t, text)
	layout, err := planOutboundLayout(f.c.outboundGroups(), nil, f.c.groupDefHashes, newCfg)
	if err != nil {
		t.Fatal(err)
	}
	if layout.groupSetChanged {
		t.Fatal("unchanged group set reported as changed")
	}
	set := outbound.NewDialerSetFromLinks(f.option, links)
	plans, created, err := f.c.prepareOutboundGroups(layout, newCfg, set, f.option)
	if err != nil {
		t.Fatal(err)
	}
	if len(plans) != 1 || !plans[0].reuse {
		t.Fatalf("plan = %+v, want one reused group", plans)
	}
	if len(created) == 0 {
		t.Fatal("expected a new dialer wrapper from the fresh DialerSet")
	}
	retired, newInuse := f.c.applyPreparedOutbounds(layout, plans)
	if len(retired) != 0 {
		t.Fatalf("retired = %v, want none", retired)
	}
	if got := f.c.outboundGroups()[2]; got != oldGroup {
		t.Fatal("reused group was replaced")
	}
	if got := f.c.outboundGroups()[2].Dialers[0]; got != oldDialer {
		t.Fatal("reused group lost its existing dialer instance")
	}
	found := false
	for _, d := range newInuse {
		if d == oldDialer {
			found = true
		}
	}
	if !found {
		t.Fatal("old dialer missing from new in-use set")
	}
	for _, d := range created {
		_ = d.Close()
	}
}

func TestApplyTopologyAddsAndRemovesGroups(t *testing.T) {
	links := map[string][]string{
		"sub": {"socks5://127.0.0.1:1081", "socks5://127.0.0.1:1082"},
	}
	oldText := `group {
  a {
    filter: name(keyword: '1081')
    policy: min_moving_avg
  }
}`
	f := newTopoFixture(t, oldText, links)
	newText := `group {
  a {
    filter: name(keyword: '1081')
    policy: min_moving_avg
  }
  b {
    filter: name(keyword: '1082')
    policy: min_moving_avg
  }
}`
	newCfg := mustParseGroups(t, newText)
	layout, err := planOutboundLayout(f.c.outboundGroups(), nil, f.c.groupDefHashes, newCfg)
	if err != nil {
		t.Fatal(err)
	}
	if !layout.groupSetChanged {
		t.Fatal("added group did not flag set change")
	}
	set := outbound.NewDialerSetFromLinks(f.option, links)
	plans, created, err := f.c.prepareOutboundGroups(layout, newCfg, set, f.option)
	if err != nil {
		t.Fatal(err)
	}
	retired, _ := f.c.applyPreparedOutbounds(layout, plans)
	if len(retired) != 0 {
		t.Fatalf("add-only retired %v", retired)
	}
	if len(f.c.outboundGroups()) < 4 || f.c.outboundGroups()[2] != f.oldGrps[2] {
		t.Fatal("existing group was not preserved at its stable id")
	}
	if f.c.outboundGroups()[3] == nil || f.c.outboundGroups()[3].Name != "b" {
		t.Fatalf("new group b not installed at fresh id 3")
	}
	if got := f.c.outboundTable().order; len(got) != 4 || got[3] != 3 {
		t.Fatalf("order = %v, want b at id 3", got)
	}

	// Now remove group b. Its id must be reported removed and the group retired.
	removeText := `group {
  a {
    filter: name(keyword: '1081')
    policy: min_moving_avg
  }
}`
	removeCfg := mustParseGroups(t, removeText)
	layout2, err := planOutboundLayout(f.c.outboundGroups(), nil, f.c.groupDefHashes, removeCfg)
	if err != nil {
		t.Fatal(err)
	}
	if len(layout2.removed) != 1 || layout2.removed[0] != 3 {
		t.Fatalf("removed = %v, want [3]", layout2.removed)
	}
	plans2, created2, err := f.c.prepareOutboundGroups(layout2, removeCfg, outbound.NewDialerSetFromLinks(f.option, links), f.option)
	if err != nil {
		t.Fatal(err)
	}
	retired2, _ := f.c.applyPreparedOutbounds(layout2, plans2)
	if len(retired2) != 1 || retired2[0].Name != "b" {
		t.Fatalf("retired = %v, want group b", retired2)
	}
	if len(f.c.outboundGroups()) != 3 {
		t.Fatalf("groups len = %d, want 3", len(f.c.outboundGroups()))
	}
	// The removed id stays reserved while its cached results may still name it;
	// only the id is kept, not the removed group.
	table := f.c.outboundTable()
	if !table.isRetired(3) {
		t.Fatalf("retired state = %+v, want id 3 reserved", table.retired)
	}
	// A later update must not reuse a retired id, and allocates past it.
	newText2 := `group {
  a {
    filter: name(keyword: '1081')
    policy: min_moving_avg
  }
  c {
    filter: name(keyword: '1082')
    policy: min_moving_avg
  }
}`
	newCfg2 := mustParseGroups(t, newText2)
	layout3, err := planOutboundLayout(f.c.outboundGroups(), table.retired, f.c.groupDefHashes, newCfg2)
	if err != nil {
		t.Fatal(err)
	}
	if layout3.ids["c"] != 4 {
		t.Fatalf("c id = %v, want 4 (retired 3 stays reserved)", layout3.ids["c"])
	}
	if len(layout3.removed) != 0 {
		t.Fatalf("removed = %v, want none", layout3.removed)
	}
	for _, d := range append(created, created2...) {
		_ = d.Close()
	}
}

func TestPrepareKeepsPerGroupOverrideWrappers(t *testing.T) {
	links := map[string][]string{"sub": {"socks5://127.0.0.1:1081"}}
	oldText := `group {
  base {
    filter: subtag(sub)
    policy: min_moving_avg
  }
  ov {
    filter: subtag(sub)
    policy: min_moving_avg
    check_interval: 45s
  }
}`
	f := newTopoFixture(t, oldText, links)
	baseOld := f.oldGrps[2]
	ovOld := f.oldGrps[3]
	if baseOld.Dialers[0] == ovOld.Dialers[0] {
		t.Fatal("override group shared the base wrapper")
	}
	if checkOptionKey(baseOld.Dialers[0].GlobalOption) == checkOptionKey(ovOld.Dialers[0].GlobalOption) {
		t.Fatal("override wrapper check option key equals base")
	}

	// Change base's filter (same node) so its group object is rebuilt. It must
	// keep its own base wrapper, not pick ov's override clone.
	newText := `group {
  base {
    filter: subtag(sub) && !name(keyword: 'zzz')
    policy: min_moving_avg
  }
  ov {
    filter: subtag(sub)
    policy: min_moving_avg
    check_interval: 45s
  }
}`
	newCfg := mustParseGroups(t, newText)
	layout, err := planOutboundLayout(f.c.outboundGroups(), nil, f.c.groupDefHashes, newCfg)
	if err != nil {
		t.Fatal(err)
	}
	set := outbound.NewDialerSetFromLinks(f.option, links)
	plans, created, err := f.c.prepareOutboundGroups(layout, newCfg, set, f.option)
	if err != nil {
		t.Fatal(err)
	}
	if plans[0].reuse {
		t.Fatal("changed base group unexpectedly reused as an object")
	}
	if got := plans[0].dialers[0]; got != baseOld.Dialers[0] {
		t.Fatal("rebuilt base group did not keep its own base wrapper")
	}
	if _, _ = f.c.applyPreparedOutbounds(layout, plans); f.c.outboundGroups()[3] != ovOld {
		t.Fatal("unchanged override group object was replaced")
	}
	if got := f.c.outboundGroups()[3].Dialers[0]; got != ovOld.Dialers[0] {
		t.Fatal("unchanged override group did not keep its own wrapper")
	}
	for _, d := range created {
		_ = d.Close()
	}
}

func TestPrepareNewGroupPicksMatchingCheckOptionWrapper(t *testing.T) {
	links := map[string][]string{"sub": {"socks5://127.0.0.1:1081"}}
	oldText := `group {
  ov {
    filter: subtag(sub)
    policy: min_moving_avg
    check_interval: 45s
  }
}`
	f := newTopoFixture(t, oldText, links)
	ovDialer := f.oldGrps[2].Dialers[0]

	// A new override group with the same 45s option may share the existing
	// matching wrapper; one with a different option must not.
	newText := `group {
  ov {
    filter: subtag(sub)
    policy: min_moving_avg
    check_interval: 45s
  }
  same {
    filter: subtag(sub)
    policy: min_moving_avg
    check_interval: 45s
  }
  other {
    filter: subtag(sub)
    policy: min_moving_avg
    check_interval: 90s
  }
}`
	newCfg := mustParseGroups(t, newText)
	layout, err := planOutboundLayout(f.c.outboundGroups(), nil, f.c.groupDefHashes, newCfg)
	if err != nil {
		t.Fatal(err)
	}
	plans, created, err := f.c.prepareOutboundGroups(layout, newCfg, outbound.NewDialerSetFromLinks(f.option, links), f.option)
	if err != nil {
		t.Fatal(err)
	}
	if got := plans[1].dialers[0]; got != ovDialer {
		t.Fatal("new group with matching check options did not reuse the matching wrapper")
	}
	if got := plans[2].dialers[0]; got == ovDialer {
		t.Fatal("new group with different check options reused the 45s wrapper")
	}
	if checkOptionKey(plans[2].dialers[0].GlobalOption) == checkOptionKey(ovDialer.GlobalOption) {
		t.Fatal("new group's wrapper does not carry its own check options")
	}
	for _, d := range created {
		_ = d.Close()
	}
}

func TestPrepareClonesSharedWrapperForCheckOptionChange(t *testing.T) {
	links := map[string][]string{"sub": {"socks5://127.0.0.1:1081"}}
	oldText := `group {
  a {
    filter: subtag(sub)
    policy: min_moving_avg
  }
  b {
    filter: subtag(sub)
    policy: min_moving_avg
  }
}`
	f := newTopoFixture(t, oldText, links)
	oldA := f.oldGrps[2]
	oldB := f.oldGrps[3]
	if oldA.Dialers[0] != oldB.Dialers[0] {
		t.Fatal("precondition: non-override groups should share the base wrapper")
	}
	shared := oldA.Dialers[0]

	newText := `group {
  a {
    filter: subtag(sub)
    policy: min_moving_avg
    check_interval: 45s
  }
  b {
    filter: subtag(sub)
    policy: min_moving_avg
  }
}`
	newCfg := mustParseGroups(t, newText)
	layout, err := planOutboundLayout(f.c.outboundGroups(), nil, f.c.groupDefHashes, newCfg)
	if err != nil {
		t.Fatal(err)
	}
	plans, created, err := f.c.prepareOutboundGroups(layout, newCfg, outbound.NewDialerSetFromLinks(f.option, links), f.option)
	if err != nil {
		t.Fatal(err)
	}
	if plans[0].reuse {
		t.Fatal("group a should be rebuilt for its changed check options")
	}
	gotA := plans[0].dialers[0]
	if gotA == shared {
		t.Fatal("group a kept the shared base wrapper instead of cloning it for new check options")
	}
	if checkOptionKey(gotA.GlobalOption) == checkOptionKey(shared.GlobalOption) {
		t.Fatal("cloned wrapper did not get the new check option")
	}
	if gotA.Property != shared.Property {
		t.Fatal("cloned wrapper lost the node Property")
	}
	if plans[1].reuse != true {
		t.Fatal("group b should still be reused")
	}

	f.c.applyPreparedOutbounds(layout, plans)
	if f.c.outboundGroups()[2].Dialers[0] != gotA {
		t.Fatal("group a did not use the cloned wrapper")
	}
	if f.c.outboundGroups()[3].Dialers[0] != shared {
		t.Fatal("group b lost its shared base wrapper")
	}
	_ = created
}

func TestGroupToleranceOnlyOverrideSharesBaseWrapper(t *testing.T) {
	links := map[string][]string{"sub": {"socks5://127.0.0.1:1081"}}
	text := `group {
  base {
    filter: subtag(sub)
    policy: min_moving_avg
  }
  tol {
    filter: subtag(sub)
    policy: min_moving_avg
    check_tolerance: 3s
  }
}`
	f := newTopoFixture(t, text, links)
	base, tol := f.oldGrps[2], f.oldGrps[3]
	if base.Dialers[0] != tol.Dialers[0] {
		t.Fatal("tolerance-only override cloned the dialer wrapper at group creation")
	}
}

func TestPrepareToleranceOnlyChangeReusesWrapper(t *testing.T) {
	links := map[string][]string{"sub": {"socks5://127.0.0.1:1081"}}
	oldText := `group {
  a {
    filter: subtag(sub)
    policy: min_moving_avg
    check_interval: 45s
  }
}`
	f := newTopoFixture(t, oldText, links)
	oldDialer := f.oldGrps[2].Dialers[0]
	newText := `group {
  a {
    filter: subtag(sub)
    policy: min_moving_avg
    check_interval: 45s
    check_tolerance: 3s
  }
}`
	newCfg := mustParseGroups(t, newText)
	layout, err := planOutboundLayout(f.c.outboundGroups(), nil, f.c.groupDefHashes, newCfg)
	if err != nil {
		t.Fatal(err)
	}
	plans, _, err := f.c.prepareOutboundGroups(layout, newCfg, outbound.NewDialerSetFromLinks(f.option, links), f.option)
	if err != nil {
		t.Fatal(err)
	}
	if plans[0].dialers[0] != oldDialer {
		t.Fatal("tolerance-only change cloned the dialer wrapper")
	}
	if plans[0].option == nil || plans[0].option.CheckOptionsKey() == "" ||
		plans[0].option.CheckOptionsProvider.CheckOptions().CheckTolerance != 3*time.Second {
		t.Fatal("group selector option did not receive the new tolerance")
	}
}

func TestPreparePureRenameKeepsIDAndDialer(t *testing.T) {
	links := map[string][]string{"sub": {"socks5://127.0.0.1:1081"}}
	oldText := `group {
  a {
    filter: subtag(sub)
    policy: min_moving_avg
  }
}`
	f := newTopoFixture(t, oldText, links)
	oldDialer := f.oldGrps[2].Dialers[0]

	newText := `group {
  b {
    filter: subtag(sub)
    policy: min_moving_avg
  }
}`
	newCfg := mustParseGroups(t, newText)
	layout, err := planOutboundLayout(f.c.outboundGroups(), nil, f.c.groupDefHashes, newCfg)
	if err != nil {
		t.Fatal(err)
	}
	if layout.ids["b"] != 2 || len(layout.removed) != 0 || !layout.groupSetChanged {
		t.Fatalf("rename layout: ids=%+v removed=%v changed=%v", layout.ids, layout.removed, layout.groupSetChanged)
	}
	plans, created, err := f.c.prepareOutboundGroups(layout, newCfg, outbound.NewDialerSetFromLinks(f.option, links), f.option)
	if err != nil {
		t.Fatal(err)
	}
	if plans[0].id != 2 {
		t.Fatalf("plan id = %v, want 2", plans[0].id)
	}
	f.c.applyPreparedOutbounds(layout, plans)
	if got := f.c.outboundGroups()[2]; got == nil || got.Name != "b" {
		t.Fatalf("group at old id = %v, want renamed b", got)
	}
	if got := f.c.outboundGroups()[2].Dialers[0]; got != oldDialer {
		t.Fatal("pure rename did not reuse the group's dialer instance")
	}
	for _, d := range created {
		_ = d.Close()
	}
}

func TestPlanOutboundLayoutReservesRetiredIDs(t *testing.T) {
	old := layoutGroups("a", "b") // a=2, b=3
	retired := map[consts.OutboundIndex]retiredOutbound{
		4: {},
	}
	layout, err := planOutboundLayout(old, retired, nil, cfgGroups("a", "b", "d"))
	if err != nil {
		t.Fatal(err)
	}
	// used = {direct, block, a, b, retired 4}; the lowest free id is 5.
	if layout.ids["d"] != 5 {
		t.Fatalf("d id = %v, want 5 (retired 4 stays reserved)", layout.ids["d"])
	}
	if len(layout.removed) != 0 {
		t.Fatalf("removed = %v, want none", layout.removed)
	}
}

func TestRouteDialOptionReroutesRetiredOutbound(t *testing.T) {
	links := map[string][]string{
		"sub": {"socks5://127.0.0.1:1081", "socks5://127.0.0.1:1082"},
	}
	text := `group {
  proxy {
    filter: name(keyword: '1081')
    policy: min_moving_avg
  }
  other {
    filter: name(keyword: '1082')
    policy: min_moving_avg
  }
}`
	f := newTopoFixture(t, text, links)
	f.c.routingMatcher.Store(buildExplainMatcher(t, `routing {
    ip(1.2.3.4) -> other
    fallback: proxy
}
`))
	// Retire proxy (id 2).
	tbl := *f.c.outboundTable()
	tbl.retired = map[consts.OutboundIndex]retiredOutbound{2: {}}
	f.c.outbounds.Store(&tbl)

	networkType := common.GetNetworkType(consts.L4ProtoStr_TCP, netip.MustParseAddr("1.2.3.4"))
	var opt DialOption
	// A new connection carrying a retired verdict must be routed by the
	// current userspace rules (other, id 3), not handed to the retired group.
	res := &bpfRoutingResult{Outbound: uint8(2)}
	if err := f.c.RouteDialOption(
		netip.MustParseAddrPort("192.168.1.5:40000"),
		netip.MustParseAddrPort("1.2.3.4:443"),
		"", networkType, res, &opt,
	); err != nil {
		t.Fatalf("RouteDialOption: %v", err)
	}
	if opt.Outbound == nil || opt.Outbound.Name != "other" {
		t.Fatalf("outbound = %v, want other", opt.Outbound)
	}
}

func TestRouteDialOptionRejectsRetiredFallback(t *testing.T) {
	links := map[string][]string{
		"sub": {"socks5://127.0.0.1:1081", "socks5://127.0.0.1:1082"},
	}
	text := `group {
  proxy {
    filter: name(keyword: '1081')
    policy: min_moving_avg
  }
  other {
    filter: name(keyword: '1082')
    policy: min_moving_avg
  }
}`
	f := newTopoFixture(t, text, links)
	f.c.routingMatcher.Store(buildExplainMatcher(t, `routing {
    ip(1.2.3.4) -> other
    fallback: proxy
}
`))
	tbl := *f.c.outboundTable()
	tbl.retired = map[consts.OutboundIndex]retiredOutbound{2: {}}
	f.c.outbounds.Store(&tbl)

	networkType := common.GetNetworkType(consts.L4ProtoStr_TCP, netip.MustParseAddr("5.6.7.8"))
	var opt DialOption
	res := &bpfRoutingResult{Outbound: uint8(2)}
	err := f.c.RouteDialOption(
		netip.MustParseAddrPort("192.168.1.5:40000"),
		netip.MustParseAddrPort("5.6.7.8:443"),
		"", networkType, res, &opt,
	)
	if err == nil || !strings.Contains(err.Error(), "retired") {
		t.Fatalf("err = %v, want a retired-outbound error", err)
	}
}

func TestReclaimRetiredOutboundsWaitsRoutingCommitAndCooldown(t *testing.T) {
	now := time.Unix(1000, 0)
	graceCalls := 0
	var graceErr error
	c := &ControlPlane{
		nowFn: func() time.Time { return now },
		core: &controlPlaneCore{
			bpf: &bpfState{
				waitGracePeriodFn: func() error {
					graceCalls++
					return graceErr
				},
			},
		},
	}
	c.outbounds.Store(&outboundTable{
		groups: layoutGroups("a"),
		retired: map[consts.OutboundIndex]retiredOutbound{
			3: {retiredAt: now, routingPending: true},
		},
	})

	scanCalls := 0
	var tuples []uint8
	scan := func(visit func(outbound uint8)) error {
		scanCalls++
		for _, id := range tuples {
			visit(id)
		}
		return nil
	}

	// 1. Even after cooldown, routingPending blocks grace wait, scan, and reclaim.
	now = now.Add(retiredOutboundCooldown + 10*time.Second)
	c.reclaimRetiredOutboundsWith(scan)
	if graceCalls != 0 || scanCalls != 0 || !c.outboundTable().isRetired(3) {
		t.Fatalf("routingPending: grace=%d scan=%d retired=%v, want 0/0/true", graceCalls, scanCalls, c.outboundTable().isRetired(3))
	}

	// 2. A committed rule set that still emits id 3 keeps routingPending true.
	c.markRetiredOutboundsRoutingCommitted([]bpfMatchSet{{Outbound: 3}, {Outbound: 0}})
	if !c.outboundTable().retired[3].routingPending {
		t.Fatal("routingPending cleared even though rule set still references id 3")
	}

	// 3. A committed rule set without id 3 clears routingPending and starts cooldown at now.
	c.markRetiredOutboundsRoutingCommitted([]bpfMatchSet{{Outbound: 2}, {Outbound: 0}})
	entry := c.outboundTable().retired[3]
	if entry.routingPending || !entry.retiredAt.Equal(now) {
		t.Fatalf("entry after commit = %+v, want routingPending=false retiredAt=%v", entry, now)
	}

	// 4. Before cooldown expires, grace wait and scan are skipped.
	now = now.Add(retiredOutboundCooldown - time.Second)
	c.reclaimRetiredOutboundsWith(scan)
	if graceCalls != 0 || scanCalls != 0 || !c.outboundTable().isRetired(3) {
		t.Fatalf("before cooldown: grace=%d scan=%d retired=%v, want 0/0/true", graceCalls, scanCalls, c.outboundTable().isRetired(3))
	}

	// 5. At cooldown with a live tuple referencing id 3, keep reserved.
	now = now.Add(time.Second)
	tuples = []uint8{3}
	c.reclaimRetiredOutboundsWith(scan)
	if graceCalls != 1 || scanCalls != 1 || !c.outboundTable().isRetired(3) {
		t.Fatalf("referenced: grace=%d scan=%d retired=%v, want 1/1/true", graceCalls, scanCalls, c.outboundTable().isRetired(3))
	}

	// 6. Grace barrier failure skips scan and keeps id 3 reserved.
	tuples = nil
	graceErr = errors.New("rcu failed")
	c.reclaimRetiredOutboundsWith(scan)
	if graceCalls != 2 || scanCalls != 1 || !c.outboundTable().isRetired(3) {
		t.Fatalf("grace error: grace=%d scan=%d retired=%v, want 2/1/true", graceCalls, scanCalls, c.outboundTable().isRetired(3))
	}

	// 7. At cooldown with grace succeeding and no references, reclaim id 3.
	graceErr = nil
	c.reclaimRetiredOutboundsWith(scan)
	if graceCalls != 3 || scanCalls != 2 || c.outboundTable().isRetired(3) {
		t.Fatalf("reclaim: grace=%d scan=%d retired=%v, want 3/2/false", graceCalls, scanCalls, c.outboundTable().isRetired(3))
	}
}

func TestReclaimRetiredOutboundsEdgeCases(t *testing.T) {
	t.Run("nil bpfObjects does not panic", func(t *testing.T) {
		c := &ControlPlane{core: &controlPlaneCore{bpf: &bpfState{}}}
		c.reclaimRetiredOutbounds()
	})

	t.Run("mixed states, scan error, and concurrent commit merge", func(t *testing.T) {
		now := time.Unix(2000, 0)
		c := &ControlPlane{
			nowFn: func() time.Time { return now },
			core: &controlPlaneCore{
				bpf: &bpfState{waitGracePeriodFn: func() error { return nil }},
			},
		}
		c.outbounds.Store(&outboundTable{
			groups: layoutGroups("a"),
			retired: map[consts.OutboundIndex]retiredOutbound{
				3: {retiredAt: now.Add(-retiredOutboundCooldown), routingPending: true}, // pending
				4: {retiredAt: now.Add(-retiredOutboundCooldown + time.Second)},         // in cooldown
				5: {retiredAt: now.Add(-retiredOutboundCooldown)},                       // referenced
				6: {retiredAt: now.Add(-retiredOutboundCooldown)},                       // eligible
			},
		})

		// Scan error keeps eligible id 6 reserved.
		c.reclaimRetiredOutboundsWith(func(func(uint8)) error {
			return errors.New("iter failed")
		})
		if !c.outboundTable().isRetired(6) {
			t.Fatal("id 6 reclaimed despite scan error")
		}

		// Reclaim id 6 while concurrently marking id 3 routing-committed inside scanTuples.
		c.reclaimRetiredOutboundsWith(func(visit func(uint8)) error {
			visit(5)
			c.markRetiredOutboundsRoutingCommitted([]bpfMatchSet{{Outbound: 2}})
			return nil
		})
		tbl := c.outboundTable()
		if tbl.isRetired(6) {
			t.Fatal("eligible id 6 was not reclaimed")
		}
		if !tbl.isRetired(4) || !tbl.isRetired(5) || !tbl.isRetired(3) {
			t.Fatalf("unexpected retired map after mixed reclaim: %+v", tbl.retired)
		}
		if tbl.retired[3].routingPending {
			t.Fatal("concurrent markRetiredOutboundsRoutingCommitted update was clobbered")
		}
	})
}

func TestReparseDynamicSectionsAllowsOmittedOrEmptyGroup(t *testing.T) {
	for _, tc := range []struct {
		name string
		body string
	}{
		{name: "omitted group", body: "global {}\nrouting {}\n"},
		{name: "empty group", body: "global {}\ngroup {}\nrouting {}\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "config.dae")
			if err := os.WriteFile(path, []byte(tc.body), 0o600); err != nil {
				t.Fatalf("write config: %v", err)
			}
			c := &ControlPlane{cfgFile: path}
			groups, _, _, _, err := c.reparseDynamicSections()
			if err != nil {
				t.Fatalf("reparseDynamicSections(%s): %v", tc.name, err)
			}
			if len(groups) != 0 {
				t.Fatalf("groups = %+v, want empty", groups)
			}
		})
	}
}
