/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package routing

import (
	"cmp"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"

	"github.com/daeuniverse/dae/common"
	"github.com/daeuniverse/dae/common/assets"
	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/pkg/config_parser"
	"github.com/daeuniverse/dae/pkg/geodata"
	log "github.com/daeuniverse/dae/pkg/logger"
	"github.com/oschwald/maxminddb-golang/v2"
)

type RulesOptimizer interface {
	Optimize(rules []*config_parser.RoutingRule) ([]*config_parser.RoutingRule, error)
}

func cloneParam(p *config_parser.Param) *config_parser.Param {
	if p == nil {
		return nil
	}
	cp := *p
	if p.AndFunctions != nil {
		cp.AndFunctions = make([]*config_parser.Function, len(p.AndFunctions))
		for i, f := range p.AndFunctions {
			cp.AndFunctions[i] = cloneFunction(f)
		}
	}
	if p.Annotation != nil {
		cp.Annotation = make([]*config_parser.Param, len(p.Annotation))
		for i, a := range p.Annotation {
			cp.Annotation[i] = cloneParam(a)
		}
	}
	return &cp
}

func cloneFunction(f *config_parser.Function) *config_parser.Function {
	if f == nil {
		return nil
	}
	cp := *f
	if f.Params != nil {
		cp.Params = make([]*config_parser.Param, len(f.Params))
		for i, p := range f.Params {
			cp.Params[i] = cloneParam(p)
		}
	}
	return &cp
}

func DeepCloneRules(rules []*config_parser.RoutingRule) (newRules []*config_parser.RoutingRule) {
	if rules == nil {
		return nil
	}
	newRules = make([]*config_parser.RoutingRule, len(rules))
	for i, r := range rules {
		if r == nil {
			continue
		}
		cp := &config_parser.RoutingRule{
			Outbound: *cloneFunction(&r.Outbound),
		}
		if r.AndFunctions != nil {
			cp.AndFunctions = make([]*config_parser.Function, len(r.AndFunctions))
			for j, f := range r.AndFunctions {
				cp.AndFunctions[j] = cloneFunction(f)
			}
		}
		newRules[i] = cp
	}
	return newRules
}

func ApplyRulesOptimizers(rules []*config_parser.RoutingRule, optimizers ...RulesOptimizer) ([]*config_parser.RoutingRule, error) {
	rules = DeepCloneRules(rules)
	var err error
	for _, opt := range optimizers {
		if rules, err = opt.Optimize(rules); err != nil {
			return nil, err
		}
	}
	return rules, err
}

type AliasOptimizer struct {
}

func (o *AliasOptimizer) Optimize(rules []*config_parser.RoutingRule) ([]*config_parser.RoutingRule, error) {
	for _, rule := range rules {
		for _, function := range rule.AndFunctions {
			switch function.Name {
			case "dport":
				function.Name = consts.Function_Port
			case "dip":
				function.Name = consts.Function_Ip
			}
			for _, param := range function.Params {
				switch function.Name {
				case consts.Function_Domain:
					// Rewrite to authoritative key name.
					switch param.Key {
					case "", "domain":
						param.Key = string(consts.RoutingDomainKey_Suffix)
					case "contains":
						param.Key = string(consts.RoutingDomainKey_Keyword)
					default:
					}
				}
			}
		}
	}
	return rules, nil
}

type MergeAndSortRulesOptimizer struct {
}

func (o *MergeAndSortRulesOptimizer) Optimize(rules []*config_parser.RoutingRule) ([]*config_parser.RoutingRule, error) {
	if len(rules) == 0 {
		return rules, nil
	}
	// Sort AndFunctions by FunctionName.
	for _, rule := range rules {
		slices.SortStableFunc(rule.AndFunctions, func(a, b *config_parser.Function) int {
			return cmp.Compare(a.Name, b.Name)
		})
	}
	// Merge non-negated singleton rules with the same outbound:
	//   A -> X ; B -> X  <=>  (A || B) -> X
	// Negated rules must NOT be merged because (!A || !B) == !(A && B) != !(A || B).
	var newRules []*config_parser.RoutingRule
	mergingRule := rules[0]
	mergingOutbound := mergingRule.Outbound.MarshalString(true, false, true)
	for i := 1; i < len(rules); i++ {
		if len(mergingRule.AndFunctions) == 1 &&
			len(rules[i].AndFunctions) == 1 &&
			!mergingRule.AndFunctions[0].Not &&
			!rules[i].AndFunctions[0].Not &&
			mergingRule.AndFunctions[0].Name == rules[i].AndFunctions[0].Name &&
			rules[i].Outbound.MarshalString(true, false, true) == mergingOutbound {
			mergingRule.AndFunctions[0].Params = append(mergingRule.AndFunctions[0].Params, rules[i].AndFunctions[0].Params...)
		} else {
			newRules = append(newRules, mergingRule)
			mergingRule = rules[i]
			mergingOutbound = mergingRule.Outbound.MarshalString(true, false, true)
		}
	}
	newRules = append(newRules, mergingRule)
	// Sort ParamList.
	for i := range newRules {
		for _, function := range newRules[i].AndFunctions {
			if function.Name == consts.Function_Ip || function.Name == consts.Function_SourceIp {
				// Sort by IPv4, IPv6, vals.
				slices.SortStableFunc(function.Params, func(a, b *config_parser.Param) int {
					vi, vj := 4, 4
					if strings.Contains(a.Val, ":") {
						vi = 6
					}
					if strings.Contains(b.Val, ":") {
						vj = 6
					}
					if vi == vj {
						return cmp.Compare(a.Val, b.Val)
					}
					return cmp.Compare(vi, vj)
				})
			} else {
				// Sort by keys, vals.
				slices.SortStableFunc(function.Params, func(a, b *config_parser.Param) int {
					if a.Key == b.Key {
						return cmp.Compare(a.Val, b.Val)
					}
					return cmp.Compare(a.Key, b.Key)
				})
			}
		}
	}
	return newRules, nil
}

type DeduplicateParamsOptimizer struct {
}

func deduplicateParams(list []*config_parser.Param) []*config_parser.Param {
	if len(list) <= 1 {
		return list
	}
	type simpleParamKey struct{ key, val string }
	res := make([]*config_parser.Param, 0, len(list))
	simple := make(map[simpleParamKey]struct{}, len(list))
	var complexSet map[string]struct{}
	for _, v := range list {
		if v.AndFunctions == nil && len(v.Annotation) == 0 {
			k := simpleParamKey{key: v.Key, val: v.Val}
			if _, ok := simple[k]; ok {
				continue
			}
			simple[k] = struct{}{}
		} else {
			if complexSet == nil {
				complexSet = make(map[string]struct{})
			}
			s := v.String(true, false)
			if _, ok := complexSet[s]; ok {
				continue
			}
			complexSet[s] = struct{}{}
		}
		res = append(res, v)
	}
	return res
}

func (o *DeduplicateParamsOptimizer) Optimize(rules []*config_parser.RoutingRule) ([]*config_parser.RoutingRule, error) {
	for _, rule := range rules {
		for _, f := range rule.AndFunctions {
			f.Params = deduplicateParams(f.Params)
		}
	}
	return rules, nil
}

type mmdbCache struct {
	fieldCache map[string]map[string][]string // fieldName -> fieldValue -> subnets
}

type DatReaderOptimizer struct {
	LocationFinder  *assets.LocationFinder
	mmdbCaches      map[string]mmdbCache // filename -> cache
	mmdbCachesMutex sync.RWMutex

	// geoSiteCaches / geoIpCaches dedup repeated geosite/geoip expansion
	// within a single optimizer instance. Each ApplyRulesOptimizers call
	// creates a fresh DatReaderOptimizer, so these caches are transient: they
	// avoid re-reading + re-expanding the same (file, code) several times
	// during one section's rule build (e.g. geosite:cn referenced twice) and
	// are released once that build completes — no persistent memory cost.
	geoSiteCaches  map[string]map[string][]*config_parser.Param // filename -> code -> params
	geoIpCaches    map[string]map[string][]*config_parser.Param // filename -> code -> params
	geoIndexCaches map[string]*geodata.Index                    // filePath -> offset index (nil = fallback)
	geoCachesMutex sync.RWMutex
}

// getGeoIndex returns a cached single-pass code->offset index for filePath, or
// nil when the file uses a non-standard layout (caller falls back transparently
// to UnmarshalGeoSite/UnmarshalGeoIp).
func (o *DatReaderOptimizer) getGeoIndex(filePath string) *geodata.Index {
	o.geoCachesMutex.RLock()
	idx, cached := o.geoIndexCaches[filePath]
	o.geoCachesMutex.RUnlock()
	if cached {
		return idx
	}
	built, err := geodata.BuildIndex(filePath)
	if err != nil {
		built = nil
	}
	o.geoCachesMutex.Lock()
	if o.geoIndexCaches == nil {
		o.geoIndexCaches = make(map[string]*geodata.Index)
	}
	if existing, ok := o.geoIndexCaches[filePath]; ok {
		o.geoCachesMutex.Unlock()
		return existing
	}
	o.geoIndexCaches[filePath] = built
	o.geoCachesMutex.Unlock()
	return built
}

func (o *DatReaderOptimizer) loadGeoSite(filename string, code string) (params []*config_parser.Param, err error) {
	if !strings.HasSuffix(filename, ".dat") {
		filename += ".dat"
	}
	// rawCode keeps any "@attr" suffix so distinct attr filters get distinct
	// cache entries.
	rawCode := code
	o.geoCachesMutex.RLock()
	if byCode, ok := o.geoSiteCaches[filename]; ok {
		if cached, ok := byCode[rawCode]; ok {
			o.geoCachesMutex.RUnlock()
			log.Infof("loaded %d entries from geosite cache, file: '%s', code: '%s'", len(cached), filename, rawCode)
			return cached, nil
		}
	}
	o.geoCachesMutex.RUnlock()

	filePath, err := o.LocationFinder.GetLocationAsset(filename)
	if err != nil {
		return nil, common.In("optimizer").With("filename", filename).Wrapf(err, "Failed to read geosite")
	}
	log.Debugf("Read geosite \"%v:%v\" from %v", filename, code, filePath)
	code, attr, _ := strings.Cut(code, "@")
	geoSite, err := geodata.UnmarshalGeoSiteWithIndex(filePath, o.getGeoIndex(filePath), code)
	if err != nil {
		return nil, err
	}
	if attr == "" {
		params = make([]*config_parser.Param, 0, len(geoSite.Domain))
	}
	for _, item := range geoSite.Domain {
		if attr != "" {
			// Filter by attr.
			attrHit := false
			for _, itemAttr := range item.Attribute {
				if strings.EqualFold(itemAttr.Key, attr) {
					attrHit = true
					break
				}
			}
			if !attrHit {
				continue
			}
		}

		switch item.Type {
		case geodata.Domain_Full:
			// Full.
			params = append(params, &config_parser.Param{
				Key: string(consts.RoutingDomainKey_Full),
				Val: item.Value,
			})
		case geodata.Domain_RootDomain:
			// Suffix.
			params = append(params, &config_parser.Param{
				Key: string(consts.RoutingDomainKey_Suffix),
				Val: item.Value,
			})
		case geodata.Domain_Plain:
			// Keyword.
			params = append(params, &config_parser.Param{
				Key: string(consts.RoutingDomainKey_Keyword),
				Val: item.Value,
			})
		case geodata.Domain_Regex:
			// Regex.
			params = append(params, &config_parser.Param{
				Key: string(consts.RoutingDomainKey_Regex),
				Val: item.Value,
			})
		}
	}

	o.geoCachesMutex.Lock()
	if o.geoSiteCaches == nil {
		o.geoSiteCaches = make(map[string]map[string][]*config_parser.Param)
	}
	if o.geoSiteCaches[filename] == nil {
		o.geoSiteCaches[filename] = make(map[string][]*config_parser.Param)
	}
	o.geoSiteCaches[filename][rawCode] = params
	o.geoCachesMutex.Unlock()

	log.Infof("loaded %d entries from geosite file '%s', code: '%s'", len(params), filename, rawCode)
	return params, nil
}

func (o *DatReaderOptimizer) loadGeoIp(filename string, code string) (params []*config_parser.Param, err error) {
	if !strings.HasSuffix(filename, ".dat") {
		filename += ".dat"
	}
	o.geoCachesMutex.RLock()
	if byCode, ok := o.geoIpCaches[filename]; ok {
		if cached, ok := byCode[code]; ok {
			o.geoCachesMutex.RUnlock()
			log.Infof("loaded %d entries from geoip cache, file: '%s', code: '%s'", len(cached), filename, code)
			return cached, nil
		}
	}
	o.geoCachesMutex.RUnlock()

	filePath, err := o.LocationFinder.GetLocationAsset(filename)
	if err != nil {
		return nil, common.In("optimizer").With("filename", filename).Wrapf(err, "Failed to read geoip")
	}
	log.Debugf("Read geoip \"%v:%v\" from %v", filename, code, filePath)
	geoIp, err := geodata.UnmarshalGeoIpWithIndex(filePath, o.getGeoIndex(filePath), code)
	if err != nil {
		return nil, err
	}
	if geoIp.InverseMatch {
		return nil, fmt.Errorf("not support inverse match yet")
	}
	params = make([]*config_parser.Param, 0, len(geoIp.Cidr))
	for _, item := range geoIp.Cidr {
		ip, ok := netip.AddrFromSlice(item.Ip)
		if !ok {
			return nil, fmt.Errorf("bad geoip file: %v", filename)
		}
		params = append(params, &config_parser.Param{
			Key: "",
			Val: netip.PrefixFrom(ip, int(item.Prefix)).String(),
		})
	}

	o.geoCachesMutex.Lock()
	if o.geoIpCaches == nil {
		o.geoIpCaches = make(map[string]map[string][]*config_parser.Param)
	}
	if o.geoIpCaches[filename] == nil {
		o.geoIpCaches[filename] = make(map[string][]*config_parser.Param)
	}
	o.geoIpCaches[filename][code] = params
	o.geoCachesMutex.Unlock()

	log.Infof("loaded %d entries from geoip file '%s', code: '%s'", len(params), filename, code)
	return params, nil
}

func (o *DatReaderOptimizer) loadMMDB(filename string, field string, value string) (params []*config_parser.Param, err error) {
	if !strings.HasSuffix(filename, ".mmdb") {
		filename += ".mmdb"
	}

	filePath, err := o.LocationFinder.GetLocationAsset(filename)
	if err != nil {
		return nil, common.In("optimizer").With("filename", filename).Wrapf(err, "Failed to read mmdb")
	}
	log.Debugf("Read mmdb \"%v:%v=%v\" from %v", filename, field, value, filePath)

	// 检查缓存中是否已有该字段的完整缓存
	o.mmdbCachesMutex.RLock()
	if cache, ok := o.mmdbCaches[filePath]; ok {
		if fieldCache, ok := cache.fieldCache[field]; ok {
			for _, subnet := range fieldCache[value] {
				params = append(params, &config_parser.Param{Val: subnet})
			}
			o.mmdbCachesMutex.RUnlock()
			log.Infof("loaded %d entries from mmdb cache, field: '%s', value: '%s'", len(params), field, value)
			return params, nil
		}
	}
	o.mmdbCachesMutex.RUnlock()

	db, err := maxminddb.Open(filePath)
	if err != nil {
		return nil, err
	}
	defer db.Close()

	// 如果缓存中没有这个字段的记录，则构建该字段的完整缓存
	o.mmdbCachesMutex.Lock()
	defer o.mmdbCachesMutex.Unlock()

	if o.mmdbCaches == nil {
		o.mmdbCaches = make(map[string]mmdbCache)
	}
	if _, ok := o.mmdbCaches[filePath]; !ok {
		o.mmdbCaches[filePath] = mmdbCache{
			fieldCache: make(map[string]map[string][]string),
		}
	}
	if fieldCache, ok := o.mmdbCaches[filePath].fieldCache[field]; ok {
		for _, subnet := range fieldCache[value] {
			params = append(params, &config_parser.Param{Val: subnet})
		}
		return params, nil
	}
	fc := make(map[string][]string)
	o.mmdbCaches[filePath].fieldCache[field] = fc

	// 构建该字段的完整缓存
	pathParts := strings.Split(field, "/")
	pathAny := make([]any, len(pathParts))
	for i, p := range pathParts {
		pathAny[i] = p
	}
	for result := range db.Networks() {
		var v string
		if err := result.DecodePath(&v, pathAny...); err != nil {
			delete(o.mmdbCaches[filePath].fieldCache, field)
			return nil, err
		}

		subnet := result.Prefix().String()
		v = strings.ToLower(v)
		if v == value {
			params = append(params, &config_parser.Param{Val: subnet})
		}
		fc[v] = append(fc[v], subnet)
	}
	log.Infof("loaded %d entries from mmdb file '%s', field: '%s', value: '%s'", len(params), filename, field, value)
	return params, nil
}

func (o *DatReaderOptimizer) Optimize(rules []*config_parser.RoutingRule) ([]*config_parser.RoutingRule, error) {
	var err error
	for _, rule := range rules {
		for _, f := range rule.AndFunctions {
			var newParams []*config_parser.Param
			for i, param := range f.Params {
				var params []*config_parser.Param
				switch param.Key {
				case "geosite":
					params, err = o.loadGeoSite("geosite", param.Val)
				case "geoip":
					params, err = o.loadGeoIp("geoip", param.Val)
				case "mmdb":
					field, val, ok := strings.Cut(param.Val, "=")
					if !ok || field == "" || val == "" {
						return nil, fmt.Errorf("invalid mmdb parameter %q: expected key=value", param.Val)
					}
					params, err = o.loadMMDB("geoip", strings.ToLower(field), strings.ToLower(val))
				case "ext":
					file, tag, ok := strings.Cut(param.Val, ":")
					if !ok || file == "" || tag == "" {
						return nil, fmt.Errorf("invalid ext parameter %q: expected file:tag", param.Val)
					}
					switch f.Name {
					case consts.Function_Domain, consts.Function_QName:
						params, err = o.loadGeoSite(file, tag)
					case consts.Function_Ip, consts.Function_SourceIp:
						params, err = o.loadGeoIp(file, tag)
					default:
						return nil, fmt.Errorf("unsupported extension file extraction in function %v", f.Name)
					}
				default:
					if newParams != nil {
						newParams = append(newParams, param)
					}
					continue
				}
				if err != nil {
					return nil, err
				}
				if newParams == nil {
					newParams = make([]*config_parser.Param, 0, i+len(params))
					newParams = append(newParams, f.Params[:i]...)
				}
				newParams = append(newParams, params...)
			}
			if newParams != nil {
				f.Params = newParams
			}
		}
	}
	return rules, nil
}
