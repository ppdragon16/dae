// SPDX-License-Identifier: AGPL-3.0-only

package dns

import (
	"net/url"
	"reflect"
	"testing"
)

func TestForEachUpstreamLabelFromRawConfig(t *testing.T) {
	resolvers := make([]*UpstreamResolver, 0, 3)
	for _, raw := range []string{
		"udp://1.1.1.1:53",
		"https://dns.quad9.net/dns-query",
		"udp+tcp://8.8.8.8:53",
	} {
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		resolvers = append(resolvers, &UpstreamResolver{Raw: u})
	}
	s := &Dns{upstream: resolvers}

	var labels []string
	s.ForEachUpstreamLabel(func(label string) {
		labels = append(labels, label)
	})
	want := []string{
		"udp://1.1.1.1:53",
		"https://dns.quad9.net:443/dns-query",
		"tcp+udp://8.8.8.8:53",
	}
	if !reflect.DeepEqual(labels, want) {
		t.Fatalf("labels = %v, want %v", labels, want)
	}
}
