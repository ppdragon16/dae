package control

import (
	"context"
	"reflect"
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
	layout, err := planOutboundLayout(old, nil, cfgGroups("c", "a", "b"))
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
	layout, err := planOutboundLayout(layoutGroups("a", "b"), nil, cfgGroups("a", "c"))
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
	layout2, err := planOutboundLayout(next, nil, cfgGroups("a", "c", "d"))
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
	layout, err := planOutboundLayout(layoutGroups("a"), oldDefs, newCfg)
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
	layout, err := planOutboundLayout(layoutGroups("a", "b"), oldDefs, newCfg)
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
	layout, err := planOutboundLayout(layoutGroups("r1"), oldDefs, newCfg)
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
	if _, err := planOutboundLayout(layoutGroups("a"), nil, cfgGroups("a", "a")); err == nil {
		t.Fatal("duplicate group name accepted")
	}
	if _, err := planOutboundLayout(layoutGroups("a"), nil, cfgGroups(consts.OutboundDirect.String())); err == nil {
		t.Fatal("reserved group name accepted")
	}
	bad := cfgGroups("a")
	bad[0].Redirect = "missing"
	if _, err := planOutboundLayout(layoutGroups("a"), nil, bad); err == nil {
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
		resolvedLinks:  copyResolvedLinks(links),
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
	layout, err := planOutboundLayout(f.c.outboundGroups(), f.c.groupDefHashes, newCfg)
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
	layout, err := planOutboundLayout(f.c.outboundGroups(), f.c.groupDefHashes, newCfg)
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
	layout2, err := planOutboundLayout(f.c.outboundGroups(), f.c.groupDefHashes, removeCfg)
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
	layout, err := planOutboundLayout(f.c.outboundGroups(), f.c.groupDefHashes, newCfg)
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
	layout, err := planOutboundLayout(f.c.outboundGroups(), f.c.groupDefHashes, newCfg)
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
	layout, err := planOutboundLayout(f.c.outboundGroups(), f.c.groupDefHashes, newCfg)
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
	layout, err := planOutboundLayout(f.c.outboundGroups(), f.c.groupDefHashes, newCfg)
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
	layout, err := planOutboundLayout(f.c.outboundGroups(), f.c.groupDefHashes, newCfg)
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
