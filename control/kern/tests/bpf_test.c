// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>

//go:build exclude

#define __DEBUG
#define __DEBUG_ROUTING
#define __PRINT_ROUTING_RESULT

#define __DAE_BPF_TEST
#include "../tproxy.c"
#include "./bpf_test.h"

struct {
	__uint(type, BPF_MAP_TYPE_PROG_ARRAY);
	__uint(key_size, sizeof(__u32));
	__uint(max_entries, 1);
	__array(values, int());
} entry_call_map SEC(".maps") = {
	.values = {
		[0] = &tproxy_wan_egress_l2,
	},
};

SEC("tc/pktgen/dport_match")
int testpktgen_dport_match(struct __sk_buff *skb)
{
	return set_ipv4_tcp(skb, IPV4(192,168,0,1), IPV4(1,1,1,1), 19233, 80);
}

SEC("tc/setup/dport_match")
int testsetup_dport_match(struct __sk_buff *skb)
{
	/* dport(80) -> proxy */
	struct match_set ms = {
		.port_range = {80, 80},
		.type = MatchType_Port,
		.outbound = OUTBOUND_USER_DEFINED_MIN,
	};
	bpf_map_update_elem(&routing_map, &zero_key, &ms, BPF_ANY);
	set_outbound_connectivity(OUTBOUND_USER_DEFINED_MIN);

	/* fallback: must_direct */
	set_routing_fallback(OUTBOUND_DIRECT, true, &one_key);

	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/dport_match")
int testcheck_dport_match(struct __sk_buff *skb)
{
	return check_routing_ipv4_tcp(skb,
				      TC_ACT_REDIRECT,
				      IPV4(192,168,0,1), IPV4(1,1,1,1),
				      19233, 80);
}

SEC("tc/pktgen/dport_mismatch")
int testpktgen_dport_mismatch(struct __sk_buff *skb)
{
	return set_ipv4_tcp(skb, IPV4(192,168,0,1), IPV4(1,1,1,1), 19233, 79);
}

SEC("tc/setup/dport_mismatch")
int testsetup_dport_mismatch(struct __sk_buff *skb)
{
	/* dport(80) -> proxy */
	struct match_set ms = {
		.port_range = {80, 80},
		.type = MatchType_Port,
		.outbound = OUTBOUND_USER_DEFINED_MIN,
	};
	bpf_map_update_elem(&routing_map, &zero_key, &ms, BPF_ANY);
	set_outbound_connectivity(OUTBOUND_USER_DEFINED_MIN);

	/* fallback: must_direct */
	set_routing_fallback(OUTBOUND_DIRECT, true, &one_key);

	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/dport_mismatch")
int testcheck_dport_mismatch(struct __sk_buff *skb)
{
	return check_routing_ipv4_tcp(skb,
				      (__u32)TC_ACT_UNSPEC,
				      IPV4(192,168,0,1), IPV4(1,1,1,1),
				      19233, 79);
}

SEC("tc/pktgen/ipset_match")
int testpktgen_ipset_match(struct __sk_buff *skb)
{
	return set_ipv4_tcp(skb, IPV4(192,168,0,1), IPV4(224,1,0,2), 19233, 80);
}

SEC("tc/setup/ipset_match")
int testsetup_ipset_match(struct __sk_buff *skb)
{
	/* dip(224.1.0.0/16) -> direct */
	struct match_set ms = {
		.type = MatchType_IpSet,
		.outbound = OUTBOUND_DIRECT,
	};
	bpf_map_update_elem(&routing_map, &zero_key, &ms, BPF_ANY);
	set_outbound_connectivity(OUTBOUND_DIRECT);

	struct lpm_key lpm_key = {
		.trie_key = { .prefixlen = 112 , {} }, // */16
	};
	lpm_key.data[2] = bpf_ntohl(0xffff);
	lpm_key.data[3] = bpf_ntohl(0xe0010000); // 224.1.0.0
	__u32 lpm_value = bpf_ntohl(0x01000000);
	bpf_map_update_elem(&unused_lpm_type, &lpm_key, &lpm_value, BPF_ANY);

	/* fallback: proxy */
	set_routing_fallback(OUTBOUND_USER_DEFINED_MIN, false, &one_key);

	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/ipset_match")
int testcheck_ipset_match(struct __sk_buff *skb)
{
	return check_routing_ipv4_tcp(skb,
				      (__u32)TC_ACT_UNSPEC,
				      IPV4(192,168,0,1), IPV4(224,1,0,2),
				      19233, 80);
}

SEC("tc/pktgen/ipset_mismatch")
int testpktgen_ipset_mismatch(struct __sk_buff *skb)
{
	return set_ipv4_tcp(skb, IPV4(192,168,0,1), IPV4(225,1,0,2), 19233, 80);
}

SEC("tc/setup/ipset_mismatch")
int testsetup_ipset_mismatch(struct __sk_buff *skb)
{
	// dip(224.1.0.0/16) -> direct
	struct match_set ms = {
		.type = MatchType_IpSet,
		.outbound = OUTBOUND_DIRECT,
	};
	bpf_map_update_elem(&routing_map, &zero_key, &ms, BPF_ANY);
	set_outbound_connectivity(OUTBOUND_DIRECT);

	struct lpm_key lpm_key = {
		.trie_key = { .prefixlen = 112, {} }, // */16
	};
	lpm_key.data[2] = bpf_ntohl(0xffff);
	lpm_key.data[3] = bpf_ntohl(0xe0010000); // 224.1.0.0
	__u32 lpm_value = bpf_ntohl(0x01000000);
	bpf_map_update_elem(&unused_lpm_type, &lpm_key, &lpm_value, BPF_ANY);

	/* fallback: proxy */
	set_routing_fallback(OUTBOUND_USER_DEFINED_MIN, false, &one_key);

	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/ipset_mismatch")
int testcheck_ipset_mismatch(struct __sk_buff *skb)
{
	return check_routing_ipv4_tcp(skb,
				      TC_ACT_REDIRECT,
				      IPV4(192,168,0,1), IPV4(225,1,0,2),
				      19233, 80);
}

SEC("tc/pktgen/source_ipset_match")
int testpktgen_source_ipset_match(struct __sk_buff *skb)
{
	return set_ipv4_tcp(skb, IPV4(192,168,50,1), IPV4(224,1,0,2), 19233, 80);
}

SEC("tc/setup/source_ipset_match")
int testsetup_source_ipset_match(struct __sk_buff *skb)
{
	/* sip(192.168.50.0/24) -> direct */
	struct match_set ms = {
		.type = MatchType_SourceIpSet,
		.outbound = OUTBOUND_DIRECT,
	};
	bpf_map_update_elem(&routing_map, &zero_key, &ms, BPF_ANY);
	set_outbound_connectivity(OUTBOUND_DIRECT);

	struct lpm_key lpm_key = {
		.trie_key = { .prefixlen = 120, {} },
	};
	lpm_key.data[2] = bpf_ntohl(0xffff);
	lpm_key.data[3] = bpf_ntohl(0xc0a83200); // 192.168.50.0
	__u32 lpm_value = bpf_ntohl(0x01000000);
	bpf_map_update_elem(&unused_lpm_type, &lpm_key, &lpm_value, BPF_ANY);

	/* fallback: proxy */
	set_routing_fallback(OUTBOUND_USER_DEFINED_MIN, false, &one_key);

	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/source_ipset_match")
int testcheck_source_ipset_match(struct __sk_buff *skb)
{
	return check_routing_ipv4_tcp(skb,
				      (__u32)TC_ACT_UNSPEC,
				      IPV4(192,168,50,1), IPV4(224,1,0,2),
				      19233, 80);
}

SEC("tc/pktgen/source_ipset_mismatch")
int testpktgen_source_ipset_mismatch(struct __sk_buff *skb)
{
	return set_ipv4_tcp(skb, IPV4(192,168,51,1), IPV4(224,1,0,2), 19233, 80);
}

SEC("tc/setup/source_ipset_mismatch")
int testsetup_source_ipset_mismatch(struct __sk_buff *skb)
{
	/* sip(192.168.50.0/24) -> direct */
	struct match_set ms = {
		.type = MatchType_SourceIpSet,
		.outbound = OUTBOUND_DIRECT,
	};
	bpf_map_update_elem(&routing_map, &zero_key, &ms, BPF_ANY);
	set_outbound_connectivity(OUTBOUND_DIRECT);

	struct lpm_key lpm_key = {
		.trie_key = { .prefixlen = 120, {} },
	};
	lpm_key.data[2] = bpf_ntohl(0xffff);
	lpm_key.data[3] = bpf_ntohl(0xc0a83200); // 192.168.50.0
	__u32 lpm_value = bpf_ntohl(0x01000000);
	bpf_map_update_elem(&unused_lpm_type, &lpm_key, &lpm_value, BPF_ANY);

	/* fallback: proxy */
	set_routing_fallback(OUTBOUND_USER_DEFINED_MIN, false, &one_key);

	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/source_ipset_mismatch")
int testcheck_source_ipset_mismatch(struct __sk_buff *skb)
{
	return check_routing_ipv4_tcp(skb,
				      TC_ACT_REDIRECT,
				      IPV4(192,168,51,1), IPV4(224,1,0,2),
				      19233, 80);
}

SEC("tc/pktgen/sport_match")
int testpktgen_sport_match(struct __sk_buff *skb)
{
	return set_ipv4_tcp(skb, IPV4(192,168,0,1), IPV4(1,1,1,1), 19233, 80);
}

SEC("tc/setup/sport_match")
int testsetup_sport_match(struct __sk_buff *skb)
{
	/* sport(19000-20000) -> proxy */
	struct match_set ms = {
		.port_range = {19000, 20000},
		.type = MatchType_SourcePort,
		.outbound = OUTBOUND_USER_DEFINED_MIN,
	};
	bpf_map_update_elem(&routing_map, &zero_key, &ms, BPF_ANY);
	set_outbound_connectivity(OUTBOUND_USER_DEFINED_MIN);

	/* fallback: must_direct */
	set_routing_fallback(OUTBOUND_DIRECT, true, &one_key);

	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/sport_match")
int testcheck_sport_match(struct __sk_buff *skb)
{
	return check_routing_ipv4_tcp(skb,
				      TC_ACT_REDIRECT,
				      IPV4(192,168,0,1), IPV4(1,1,1,1),
				      19233, 80);
}

SEC("tc/pktgen/sport_mismatch")
int testpktgen_sport_mismatch(struct __sk_buff *skb)
{
	return set_ipv4_tcp(skb, IPV4(192,168,0,1), IPV4(1,1,1,1), 19233, 79);
}

SEC("tc/setup/sport_mismatch")
int testsetup_sport_mismatch(struct __sk_buff *skb)
{
	/* sport(19230-19232) -> proxy */
	struct match_set ms = {
		.port_range = {19230, 19232},
		.type = MatchType_SourcePort,
		.outbound = OUTBOUND_USER_DEFINED_MIN,
	};
	bpf_map_update_elem(&routing_map, &zero_key, &ms, BPF_ANY);
	set_outbound_connectivity(OUTBOUND_USER_DEFINED_MIN);

	/* fallback: must_direct */
	set_routing_fallback(OUTBOUND_DIRECT, true, &one_key);

	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/sport_mismatch")
int testcheck_sport_mismatch(struct __sk_buff *skb)
{
	return check_routing_ipv4_tcp(skb,
				      (__u32)TC_ACT_UNSPEC,
				      IPV4(192,168,0,1), IPV4(1,1,1,1),
				      19233, 79);
}

SEC("tc/pktgen/l4proto_match")
int testpktgen_l4proto_match(struct __sk_buff *skb)
{
	return set_ipv4_tcp(skb, IPV4(192,168,0,1), IPV4(1,1,1,1), 19233, 79);
}

SEC("tc/setup/l4proto_match")
int testsetup_l4proto_match(struct __sk_buff *skb)
{
	/* l4proto(tcp) -> proxy */
	struct match_set ms = {
		.l4proto_type = L4ProtoType_TCP,
		.type = MatchType_L4Proto,
		.outbound = OUTBOUND_USER_DEFINED_MIN,
	};
	bpf_map_update_elem(&routing_map, &zero_key, &ms, BPF_ANY);
	set_outbound_connectivity(OUTBOUND_USER_DEFINED_MIN);

	/* fallback: must_direct */
	set_routing_fallback(OUTBOUND_DIRECT, true, &one_key);

	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/l4proto_match")
int testcheck_l4proto_match(struct __sk_buff *skb)
{
	return check_routing_ipv4_tcp(skb,
				      TC_ACT_REDIRECT,
				      IPV4(192,168,0,1), IPV4(1,1,1,1),
				      19233, 79);
}

SEC("tc/pktgen/l4proto_mismatch")
int testpktgen_l4proto_mismatch(struct __sk_buff *skb)
{
	return set_ipv4_tcp(skb, IPV4(192,168,0,1), IPV4(1,1,1,1), 19233, 79);
}

SEC("tc/setup/l4proto_mismatch")
int testsetup_l4proto_mismatch(struct __sk_buff *skb)
{
	/* l4proto(udp) -> proxy */
	struct match_set ms = {
		.l4proto_type = L4ProtoType_UDP,
		.type = MatchType_L4Proto,
		.outbound = OUTBOUND_USER_DEFINED_MIN,
	};
	bpf_map_update_elem(&routing_map, &zero_key, &ms, BPF_ANY);
	set_outbound_connectivity(OUTBOUND_USER_DEFINED_MIN);

	/* fallback: must_direct */
	set_routing_fallback(OUTBOUND_DIRECT, true, &one_key);

	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/l4proto_mismatch")
int testcheck_l4proto_mismatch(struct __sk_buff *skb)
{
	return check_routing_ipv4_tcp(skb,
				      (__u32)TC_ACT_UNSPEC,
				      IPV4(192,168,0,1), IPV4(1,1,1,1),
				      19233, 79);
}

SEC("tc/pktgen/ipversion_match")
int testpktgen_ipversion_match(struct __sk_buff *skb)
{
	return set_ipv4_tcp(skb, IPV4(192,168,0,1), IPV4(1,1,1,1), 19233, 79);
}

SEC("tc/setup/ipversion_match")
int testsetup_ipversion_match(struct __sk_buff *skb)
{
	/* ipversion(4) -> proxy */
	struct match_set ms = {
		.ip_version = IpVersionType_4,
		.type = MatchType_IpVersion,
		.outbound = OUTBOUND_USER_DEFINED_MIN,
	};
	bpf_map_update_elem(&routing_map, &zero_key, &ms, BPF_ANY);
	set_outbound_connectivity(OUTBOUND_USER_DEFINED_MIN);

	/* fallback: must_direct */
	set_routing_fallback(OUTBOUND_DIRECT, true, &one_key);

	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/ipversion_match")
int testcheck_ipversion_match(struct __sk_buff *skb)
{
	return check_routing_ipv4_tcp(skb,
				      TC_ACT_REDIRECT,
				      IPV4(192,168,0,1), IPV4(1,1,1,1),
				      19233, 79);
}

SEC("tc/pktgen/ipversion_mismatch")
int testpktgen_ipversion_mismatch(struct __sk_buff *skb)
{
	return set_ipv4_tcp(skb, IPV4(192,168,0,1), IPV4(1,1,1,1), 19233, 79);
}

SEC("tc/setup/ipversion_mismatch")
int testsetup_ipversion_mismatch(struct __sk_buff *skb)
{
	/* ipversion(6) -> proxy */
	struct match_set ms = {
		.ip_version = IpVersionType_6,
		.type = MatchType_IpVersion,
		.outbound = OUTBOUND_USER_DEFINED_MIN,
	};
	bpf_map_update_elem(&routing_map, &zero_key, &ms, BPF_ANY);
	set_outbound_connectivity(OUTBOUND_USER_DEFINED_MIN);

	/* fallback: must_direct */
	set_routing_fallback(OUTBOUND_DIRECT, true, &one_key);

	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/ipversion_mismatch")
int testcheck_ipversion_mismatch(struct __sk_buff *skb)
{
	return check_routing_ipv4_tcp(skb,
				      (__u32)TC_ACT_UNSPEC,
				      IPV4(192,168,0,1), IPV4(1,1,1,1),
				      19233, 79);
}

SEC("tc/pktgen/mac_match")
int testpktgen_mac_match(struct __sk_buff *skb)
{
	return set_ipv4_tcp(skb, IPV4(192,168,0,1), IPV4(1,1,1,1), 19233, 79);
}

SEC("tc/setup/mac_match")
int testsetup_mac_match(struct __sk_buff *skb)
{
	/* mac('06:07:08:09:0a:0b') -> proxy */
	struct match_set ms = {
		.type = MatchType_Mac,
		.outbound = OUTBOUND_USER_DEFINED_MIN,
	};
	bpf_map_update_elem(&routing_map, &zero_key, &ms, BPF_ANY);
	set_outbound_connectivity(OUTBOUND_USER_DEFINED_MIN);

	struct lpm_key lpm_key = {
		.trie_key = { .prefixlen = 128, {} },
	};
	__u8 *data = (__u8 *)&lpm_key.data;
	data[10] = 0x6;
	data[11] = 0x7;
	data[12] = 0x8;
	data[13] = 0x9;
	data[14] = 0xa;
	data[15] = 0xb;
	__u32 lpm_value = bpf_ntohl(0x01000000);
	bpf_map_update_elem(&unused_lpm_type, &lpm_key, &lpm_value, BPF_ANY);

	/* fallback: must_direct */
	set_routing_fallback(OUTBOUND_DIRECT, true, &one_key);

	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/mac_match")
int testcheck_mac_match(struct __sk_buff *skb)
{
	struct lpm_key lpm_key = {
		.trie_key = { .prefixlen = 128 , {} },
	};
	__u8 *data = (__u8 *)&lpm_key.data;
	data[10] = 0x6;
	data[11] = 0x7;
	data[12] = 0x8;
	data[13] = 0x9;
	data[14] = 0xa;
	data[15] = 0xb;
	bpf_map_delete_elem(&unused_lpm_type, &lpm_key);

	return check_routing_ipv4_tcp(skb,
				      TC_ACT_REDIRECT,
				      IPV4(192,168,0,1), IPV4(1,1,1,1),
				      19233, 79);
}

SEC("tc/pktgen/mac_mismatch")
int testpktgen_mac_mismatch(struct __sk_buff *skb)
{
	return set_ipv4_tcp(skb, IPV4(192,168,0,1), IPV4(1,1,1,1), 19233, 79);
}

SEC("tc/setup/mac_mismatch")
int testsetup_mac_mismatch(struct __sk_buff *skb)
{
	/* mac('00:01:02:03:04:05') -> proxy */
	struct match_set ms = {
		.type = MatchType_Mac,
		.outbound = OUTBOUND_USER_DEFINED_MIN,
	};
	bpf_map_update_elem(&routing_map, &zero_key, &ms, BPF_ANY);
	set_outbound_connectivity(OUTBOUND_USER_DEFINED_MIN);

	struct lpm_key lpm_key = {
		.trie_key = { .prefixlen = 128, {} },
	};
	__u8 *data = (__u8 *)&lpm_key.data;
	data[10] = 0x0;
	data[11] = 0x1;
	data[12] = 0x2;
	data[13] = 0x3;
	data[14] = 0x4;
	data[15] = 0x5;
	__u32 lpm_value = bpf_ntohl(0x01000000);
	bpf_map_update_elem(&unused_lpm_type, &lpm_key, &lpm_value, BPF_ANY);

	/* fallback: must_direct */
	set_routing_fallback(OUTBOUND_DIRECT, true, &one_key);

	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/mac_mismatch")
int testcheck_mac_mismatch(struct __sk_buff *skb)
{
	return check_routing_ipv4_tcp(skb,
				      (__u32)TC_ACT_UNSPEC,
				      IPV4(192,168,0,1), IPV4(1,1,1,1),
				      19233, 79);
}

SEC("tc/pktgen/dscp_match")
int testpktgen_dscp_match(struct __sk_buff *skb)
{
	return set_ipv4_tcp(skb, IPV4(192,168,0,1), IPV4(1,1,1,1), 19233, 79);
}

SEC("tc/setup/dscp_match")
int testsetup_dscp_match(struct __sk_buff *skb)
{
	/* dscp(4) -> proxy */
	struct match_set ms = {
		.dscp = 4,
		.not = false,
		.type = MatchType_Dscp,
		.outbound = OUTBOUND_USER_DEFINED_MIN,
	};
	bpf_map_update_elem(&routing_map, &zero_key, &ms, BPF_ANY);

	/* fallback: must_direct */
	set_routing_fallback(OUTBOUND_DIRECT, true, &one_key);

	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/dscp_match")
int testcheck_dscp_match(struct __sk_buff *skb)
{
	return check_routing_ipv4_tcp(skb,
				      TC_ACT_REDIRECT,
				      IPV4(192,168,0,1), IPV4(1,1,1,1),
				      19233, 79);
}

SEC("tc/pktgen/dscp_mismatch")
int testpktgen_dscp_mismatch(struct __sk_buff *skb)
{
	return set_ipv4_tcp(skb, IPV4(192,168,0,1), IPV4(1,1,1,1), 19233, 79);
}

SEC("tc/setup/dscp_mismatch")
int testsetup_dscp_mismatch(struct __sk_buff *skb)
{
	/* dscp(5) -> proxy */
	struct match_set ms = {
		.dscp = 5,
		.not = false,
		.type = MatchType_Dscp,
		.outbound = OUTBOUND_USER_DEFINED_MIN,
	};
	bpf_map_update_elem(&routing_map, &zero_key, &ms, BPF_ANY);
	set_outbound_connectivity(OUTBOUND_USER_DEFINED_MIN);

	/* fallback: must_direct */
	set_routing_fallback(OUTBOUND_DIRECT, true, &one_key);

	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/dscp_mismatch")
int testcheck_dscp_mismatch(struct __sk_buff *skb)
{
	return check_routing_ipv4_tcp(skb,
				      (__u32)TC_ACT_UNSPEC,
				      IPV4(192,168,0,1), IPV4(1,1,1,1),
				      19233, 79);
}

SEC("tc/pktgen/and_match_1")
int testpktgen_and_match_1(struct __sk_buff *skb)
{
	return set_ipv4_tcp(skb, IPV4(192,168,0,1), IPV4(1,1,1,1), 19233, 79);
}

SEC("tc/setup/and_match_1")
int testsetup_and_match_1(struct __sk_buff *skb)
{
	/* dip(1.1.0.0/16) && l4proto(tcp) && dport(1-1023, 8443) -> proxy */
	struct match_set ms1 = {
		.type = MatchType_IpSet,
		.outbound = OUTBOUND_LOGICAL_AND,
	};
	bpf_map_update_elem(&routing_map, &zero_key, &ms1, BPF_ANY);

	struct lpm_key lpm_key = {
		.trie_key = { .prefixlen = 112 , {} }, // */16
	};
	lpm_key.data[2] = bpf_ntohl(0xffff);
	lpm_key.data[3] = bpf_ntohl(0x01010000); // 1.1.0.0
	__u32 lpm_value = bpf_ntohl(0x01000000);
	bpf_map_update_elem(&unused_lpm_type, &lpm_key, &lpm_value, BPF_ANY);
	
	struct match_set ms2 = {
		.l4proto_type = L4ProtoType_TCP,
		.type = MatchType_L4Proto,
		.outbound = OUTBOUND_LOGICAL_AND,
	};
	bpf_map_update_elem(&routing_map, &one_key, &ms2, BPF_ANY);

	struct match_set ms3 = {
		.port_range = {1, 1023},
		.type = MatchType_Port,
		.outbound = OUTBOUND_LOGICAL_OR,
	};
	bpf_map_update_elem(&routing_map, &two_key, &ms3, BPF_ANY);

	struct match_set ms4 = {
		.port_range = {8443, 8443},
		.type = MatchType_Port,
		.outbound = OUTBOUND_USER_DEFINED_MIN,
	};
	bpf_map_update_elem(&routing_map, &three_key, &ms4, BPF_ANY);
	set_outbound_connectivity(OUTBOUND_USER_DEFINED_MIN);

	/* fallback: must_direct */
	set_routing_fallback(OUTBOUND_DIRECT, true, &four_key);

	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/and_match_1")
int testcheck_and_match_1(struct __sk_buff *skb)
{
	return check_routing_ipv4_tcp(skb,
				      TC_ACT_REDIRECT,
				      IPV4(192,168,0,1), IPV4(1,1,1,1),
				      19233, 79);
}

SEC("tc/pktgen/and_match_2")
int testpktgen_and_match_2(struct __sk_buff *skb)
{
	return set_ipv4_tcp(skb, IPV4(192,168,0,1), IPV4(1,1,1,1), 19233, 8443);
}

SEC("tc/setup/and_match_2")
int testsetup_and_match_2(struct __sk_buff *skb)
{
	/* dip(1.1.0.0/16) && l4proto(tcp) && dport(1-1023, 8443) -> proxy */
	struct match_set ms1 = {
		.type = MatchType_IpSet,
		.outbound = OUTBOUND_LOGICAL_AND,
	};
	bpf_map_update_elem(&routing_map, &zero_key, &ms1, BPF_ANY);

	struct lpm_key lpm_key = {
		.trie_key = { .prefixlen = 112 , {} }, // */16
	};
	lpm_key.data[2] = bpf_ntohl(0xffff);
	lpm_key.data[3] = bpf_ntohl(0x01010000); // 1.1.0.0
	__u32 lpm_value = bpf_ntohl(0x01000000);
	bpf_map_update_elem(&unused_lpm_type, &lpm_key, &lpm_value, BPF_ANY);

	struct match_set ms2 = {
		.l4proto_type = L4ProtoType_TCP,
		.type = MatchType_L4Proto,
		.outbound = OUTBOUND_LOGICAL_AND,
	};
	bpf_map_update_elem(&routing_map, &one_key, &ms2, BPF_ANY);

	struct match_set ms3 = {
		.port_range = {1, 1023},
		.type = MatchType_Port,
		.outbound = OUTBOUND_LOGICAL_OR,
	};
	bpf_map_update_elem(&routing_map, &two_key, &ms3, BPF_ANY);

	struct match_set ms4 = {
		.port_range = {8443, 8443},
		.type = MatchType_Port,
		.outbound = OUTBOUND_USER_DEFINED_MIN,
	};
	bpf_map_update_elem(&routing_map, &three_key, &ms4, BPF_ANY);
	set_outbound_connectivity(OUTBOUND_USER_DEFINED_MIN);

	/* fallback: must_direct */
	set_routing_fallback(OUTBOUND_DIRECT, true, &four_key);

	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/and_match_2")
int testcheck_and_match_2(struct __sk_buff *skb)
{
	return check_routing_ipv4_tcp(skb,
				      TC_ACT_REDIRECT,
				      IPV4(192,168,0,1), IPV4(1,1,1,1),
				      19233, 8443);
}

SEC("tc/pktgen/and_mismatch")
int testpktgen_and_mismatch(struct __sk_buff *skb)
{
	return set_ipv4_tcp(skb, IPV4(192,168,0,1), IPV4(1,1,1,1), 19233, 2333);
}

SEC("tc/setup/and_mismatch")
int testsetup_and_mismatch(struct __sk_buff *skb)
{
	/* dip(1.1.0.0/16) && l4proto(tcp) && dport(1-1023, 8443) -> proxy */
	struct match_set ms1 = {
		.type = MatchType_IpSet,
		.outbound = OUTBOUND_LOGICAL_AND,
	};
	bpf_map_update_elem(&routing_map, &zero_key, &ms1, BPF_ANY);

	struct lpm_key lpm_key = {
		.trie_key = { .prefixlen = 112 , {} }, // */16
	};
	lpm_key.data[2] = bpf_ntohl(0xffff);
	lpm_key.data[3] = bpf_ntohl(0x01010000); // 1.1.0.0
	__u32 lpm_value = bpf_ntohl(0x01000000);
	bpf_map_update_elem(&unused_lpm_type, &lpm_key, &lpm_value, BPF_ANY);

	struct match_set ms2 = {
		.l4proto_type = L4ProtoType_TCP,
		.type = MatchType_L4Proto,
		.outbound = OUTBOUND_LOGICAL_AND,
	};
	bpf_map_update_elem(&routing_map, &one_key, &ms2, BPF_ANY);

	struct match_set ms3 = {
		.port_range = {1, 1023},
		.type = MatchType_Port,
		.outbound = OUTBOUND_LOGICAL_OR,
	};
	bpf_map_update_elem(&routing_map, &two_key, &ms3, BPF_ANY);

	struct match_set ms4 = {
		.port_range = {8443, 8443},
		.type = MatchType_Port,
		.outbound = OUTBOUND_USER_DEFINED_MIN,
	};
	bpf_map_update_elem(&routing_map, &three_key, &ms4, BPF_ANY);
	set_outbound_connectivity(OUTBOUND_USER_DEFINED_MIN);

	/* fallback: must_direct */
	set_routing_fallback(OUTBOUND_DIRECT, true, &four_key);

	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/and_mismatch")
int testcheck_and_mismatch(struct __sk_buff *skb)
{
	return check_routing_ipv4_tcp(skb,
				      (__u32)TC_ACT_UNSPEC,
				      IPV4(192,168,0,1), IPV4(1,1,1,1),
				      19233, 2333);
}

SEC("tc/pktgen/not_match")
int testpktgen_not_match(struct __sk_buff *skb)
{
	return set_ipv4_tcp(skb, IPV4(192,168,0,1), IPV4(1,1,1,1), 19233, 80);
}

SEC("tc/setup/not_match")
int testsetup_not_match(struct __sk_buff *skb)
{
	/* !dport(80) -> proxy */
	struct match_set ms = {
		.port_range = {80, 80},
		.not = true,
		.type = MatchType_Port,
		.outbound = OUTBOUND_USER_DEFINED_MIN,
	};
	bpf_map_update_elem(&routing_map, &zero_key, &ms, BPF_ANY);

	/* fallback: must_direct */
	set_routing_fallback(OUTBOUND_DIRECT, true, &one_key);

	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/not_match")
int testcheck_not_match(struct __sk_buff *skb)
{
	return check_routing_ipv4_tcp(skb,
				      (__u32)TC_ACT_UNSPEC,
				      IPV4(192,168,0,1), IPV4(1,1,1,1),
				      19233, 80);
}

SEC("tc/pktgen/not_mismtach")
int testpktgen_not_mismtach(struct __sk_buff *skb)
{
	return set_ipv4_tcp(skb, IPV4(192,168,0,1), IPV4(1,1,1,1), 19233, 79);
}

SEC("tc/setup/not_mismtach")
int testsetup_not_mismtach(struct __sk_buff *skb)
{
	/* !dport(80) -> proxy */
	struct match_set ms1 = {
		.port_range = {80, 80},
		.not = true,
		.type = MatchType_Port,
		.outbound = OUTBOUND_USER_DEFINED_MIN,
	};
	bpf_map_update_elem(&routing_map, &zero_key, &ms1, BPF_ANY);

	/* fallback: must_direct */
	set_routing_fallback(OUTBOUND_DIRECT, true, &one_key);

	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/not_mismtach")
int testcheck_not_mismtach(struct __sk_buff *skb)
{
	return check_routing_ipv4_tcp(skb,
				      TC_ACT_REDIRECT,
				      IPV4(192,168,0,1), IPV4(1,1,1,1),
				      19233, 79);
}

// ---- unexpected-exit (crash) mode ------------------------------------------
//
// An established TCP flow with no routing verdict was never classified by the
// datapath (it may predate dae, have been bypassed at SYN time, or come from
// the WAN side). It keeps the historical pass-through even after a crash; a
// flow with a recorded proxy verdict is still dropped when the control plane is
// gone. DNS keeps passing in every mode.

static __always_inline int
set_crash_established_tcp(struct __sk_buff *skb)
{
	return set_ipv4_tcp_established(skb,
					IPV4(192,168,0,1), IPV4(1,1,1,1),
					40000, 443);
}

SEC("tc/pktgen/crash_established_block")
int testpktgen_crash_established_block(struct __sk_buff *skb)
{
	return set_crash_established_tcp(skb);
}

SEC("tc/setup/crash_established_block")
int testsetup_crash_established_block(struct __sk_buff *skb)
{
	set_crash_state(true, CRASH_BEHAVIOR_BLOCK);
	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/crash_established_block")
int testcheck_crash_established_block(struct __sk_buff *skb)
{
	set_crash_state(false, CRASH_BEHAVIOR_BYPASS);
	return check_routing_ipv4_tcp(skb,
				      TC_ACT_SHOT,
				      IPV4(192,168,0,1), IPV4(1,1,1,1),
				      40000, 443);
}

SEC("tc/pktgen/crash_established_respect")
int testpktgen_crash_established_respect(struct __sk_buff *skb)
{
	return set_crash_established_tcp(skb);
}

SEC("tc/setup/crash_established_respect")
int testsetup_crash_established_respect(struct __sk_buff *skb)
{
	set_crash_state(true, CRASH_BEHAVIOR_RESPECT_ROUTING);
	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/crash_established_respect")
int testcheck_crash_established_respect(struct __sk_buff *skb)
{
	set_crash_state(false, CRASH_BEHAVIOR_BYPASS);
	// Unknown established TCP keeps the historical pass-through.
	return check_routing_ipv4_tcp(skb,
				      (__u32)TC_ACT_UNSPEC,
				      IPV4(192,168,0,1), IPV4(1,1,1,1),
				      40000, 443);
}

SEC("tc/pktgen/crash_established_proxy_respect")
int testpktgen_crash_established_proxy_respect(struct __sk_buff *skb)
{
	return set_ipv4_tcp_established(skb,
					IPV4(192,168,0,1), IPV4(1,1,1,1),
					40001, 443);
}

SEC("tc/setup/crash_established_proxy_respect")
int testsetup_crash_established_proxy_respect(struct __sk_buff *skb)
{
	// A known proxy verdict must still be dropped in respect_routing.
	struct tuples_key key = {};
	key.sip.u6_addr32[2] = bpf_htonl(0xffff);
	key.sip.u6_addr32[3] = bpf_htonl(IPV4(192,168,0,1));
	key.dip.u6_addr32[2] = bpf_htonl(0xffff);
	key.dip.u6_addr32[3] = bpf_htonl(IPV4(1,1,1,1));
	key.sport = bpf_htons(40001);
	key.dport = bpf_htons(443);
	key.l4proto = IPPROTO_TCP;
	struct routing_result result = {};
	result.outbound = OUTBOUND_USER_DEFINED_MIN;
	bpf_map_update_elem(&routing_tuples_map, &key, &result, BPF_ANY);
	set_crash_state(true, CRASH_BEHAVIOR_RESPECT_ROUTING);
	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/crash_established_proxy_respect")
int testcheck_crash_established_proxy_respect(struct __sk_buff *skb)
{
	set_crash_state(false, CRASH_BEHAVIOR_BYPASS);
	return check_routing_ipv4_tcp(skb,
				      TC_ACT_SHOT,
				      IPV4(192,168,0,1), IPV4(1,1,1,1),
				      40001, 443);
}

SEC("tc/pktgen/crash_established_bypass")
int testpktgen_crash_established_bypass(struct __sk_buff *skb)
{
	return set_crash_established_tcp(skb);
}

SEC("tc/setup/crash_established_bypass")
int testsetup_crash_established_bypass(struct __sk_buff *skb)
{
	set_crash_state(true, CRASH_BEHAVIOR_BYPASS);
	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/crash_established_bypass")
int testcheck_crash_established_bypass(struct __sk_buff *skb)
{
	set_crash_state(false, CRASH_BEHAVIOR_BYPASS);
	// Legacy fail-open: every flow keeps flowing.
	return check_routing_ipv4_tcp(skb,
				      (__u32)TC_ACT_UNSPEC,
				      IPV4(192,168,0,1), IPV4(1,1,1,1),
				      40000, 443);
}

SEC("tc/pktgen/online_established_pipe")
int testpktgen_online_established_pipe(struct __sk_buff *skb)
{
	return set_crash_established_tcp(skb);
}

SEC("tc/setup/online_established_pipe")
int testsetup_online_established_pipe(struct __sk_buff *skb)
{
	// Control plane alive: an unproven established flow is still piped.
	set_crash_state(false, CRASH_BEHAVIOR_BLOCK);
	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/online_established_pipe")
int testcheck_online_established_pipe(struct __sk_buff *skb)
{
	return check_routing_ipv4_tcp(skb,
				      (__u32)TC_ACT_UNSPEC,
				      IPV4(192,168,0,1), IPV4(1,1,1,1),
				      40000, 443);
}

SEC("tc/pktgen/direct_syn_drops_stale_tuple")
int testpktgen_direct_syn_drops_stale_tuple(struct __sk_buff *skb)
{
	return set_ipv4_tcp(skb, IPV4(192,168,0,1), IPV4(1,1,1,1), 40002, 443);
}

SEC("tc/setup/direct_syn_drops_stale_tuple")
int testsetup_direct_syn_drops_stale_tuple(struct __sk_buff *skb)
{
	// New direct(mark:0) SYN reusing a 4-tuple with a closing proxied
	// entry and a new ISN. The datapath must drop that stale entry,
	// otherwise the new connection's ACK/data is treated as the old flow.
	struct tuples_key key = {};
	key.sip.u6_addr32[2] = bpf_htonl(0xffff);
	key.sip.u6_addr32[3] = bpf_htonl(IPV4(192,168,0,1));
	key.dip.u6_addr32[2] = bpf_htonl(0xffff);
	key.dip.u6_addr32[3] = bpf_htonl(IPV4(1,1,1,1));
	key.sport = bpf_htons(40002);
	key.dport = bpf_htons(443);
	key.l4proto = IPPROTO_TCP;
	struct routing_result result = {};
	result.outbound = OUTBOUND_USER_DEFINED_MIN;
	result.state = STATE_CLOSING;
	result.syn_seq = bpf_htonl(TEST_TCP_SYN_SEQ ^ 1U);
	bpf_map_update_elem(&routing_tuples_map, &key, &result, BPF_ANY);
	set_crash_state(false, CRASH_BEHAVIOR_BLOCK);
	set_routing_fallback(OUTBOUND_DIRECT, true, &one_key);
	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/direct_syn_drops_stale_tuple")
int testcheck_direct_syn_drops_stale_tuple(struct __sk_buff *skb)
{
	if (check_routing_ipv4_tcp(skb, (__u32)TC_ACT_UNSPEC,
				   IPV4(192,168,0,1), IPV4(1,1,1,1),
				   40002, 443))
		return TC_ACT_SHOT;
	struct tuples_key key = {};
	key.sip.u6_addr32[2] = bpf_htonl(0xffff);
	key.sip.u6_addr32[3] = bpf_htonl(IPV4(192,168,0,1));
	key.dip.u6_addr32[2] = bpf_htonl(0xffff);
	key.dip.u6_addr32[3] = bpf_htonl(IPV4(1,1,1,1));
	key.sport = bpf_htons(40002);
	key.dport = bpf_htons(443);
	key.l4proto = IPPROTO_TCP;
	if (bpf_map_lookup_elem(&routing_tuples_map, &key)) {
		bpf_printk("stale routing tuple survived a new direct SYN\n");
		return TC_ACT_SHOT;
	}
	return TC_ACT_OK;
}

SEC("tc/pktgen/direct_syn_keeps_active_same_isn")
int testpktgen_direct_syn_keeps_active_same_isn(struct __sk_buff *skb)
{
	return set_ipv4_tcp(skb, IPV4(192,168,0,1), IPV4(1,1,1,1), 40003, 443);
}

SEC("tc/setup/direct_syn_keeps_active_same_isn")
int testsetup_direct_syn_keeps_active_same_isn(struct __sk_buff *skb)
{
	// Same-ISN SYN on an ACTIVE proxied entry is a retransmit/duplicate SYN
	// of the old connection; its entry must survive.
	struct tuples_key key = {};
	key.sip.u6_addr32[2] = bpf_htonl(0xffff);
	key.sip.u6_addr32[3] = bpf_htonl(IPV4(192,168,0,1));
	key.dip.u6_addr32[2] = bpf_htonl(0xffff);
	key.dip.u6_addr32[3] = bpf_htonl(IPV4(1,1,1,1));
	key.sport = bpf_htons(40003);
	key.dport = bpf_htons(443);
	key.l4proto = IPPROTO_TCP;
	struct routing_result result = {};
	result.outbound = OUTBOUND_USER_DEFINED_MIN;
	result.state = STATE_ACTIVE;
	result.syn_seq = bpf_htonl(TEST_TCP_SYN_SEQ);
	bpf_map_update_elem(&routing_tuples_map, &key, &result, BPF_ANY);
	set_crash_state(false, CRASH_BEHAVIOR_BLOCK);
	set_routing_fallback(OUTBOUND_DIRECT, true, &one_key);
	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/direct_syn_keeps_active_same_isn")
int testcheck_direct_syn_keeps_active_same_isn(struct __sk_buff *skb)
{
	if (check_routing_ipv4_tcp(skb, (__u32)TC_ACT_UNSPEC,
				   IPV4(192,168,0,1), IPV4(1,1,1,1),
				   40003, 443))
		return TC_ACT_SHOT;
	struct tuples_key key = {};
	key.sip.u6_addr32[2] = bpf_htonl(0xffff);
	key.sip.u6_addr32[3] = bpf_htonl(IPV4(192,168,0,1));
	key.dip.u6_addr32[2] = bpf_htonl(0xffff);
	key.dip.u6_addr32[3] = bpf_htonl(IPV4(1,1,1,1));
	key.sport = bpf_htons(40003);
	key.dport = bpf_htons(443);
	key.l4proto = IPPROTO_TCP;
	struct routing_result *r =
		bpf_map_lookup_elem(&routing_tuples_map, &key);
	if (!r || r->outbound != OUTBOUND_USER_DEFINED_MIN) {
		bpf_printk("same-ISN SYN deleted the active tuple\n");
		return TC_ACT_SHOT;
	}
	return TC_ACT_OK;
}

SEC("tc/pktgen/direct_syn_keeps_active_new_isn")
int testpktgen_direct_syn_keeps_active_new_isn(struct __sk_buff *skb)
{
	return set_ipv4_tcp(skb, IPV4(192,168,0,1), IPV4(1,1,1,1), 40004, 443);
}

SEC("tc/setup/direct_syn_keeps_active_new_isn")
int testsetup_direct_syn_keeps_active_new_isn(struct __sk_buff *skb)
{
	// Even a new-ISN SYN must not delete an ACTIVE entry; it may be a
	// spoofed mid-stream SYN while the real connection is still alive.
	struct tuples_key key = {};
	key.sip.u6_addr32[2] = bpf_htonl(0xffff);
	key.sip.u6_addr32[3] = bpf_htonl(IPV4(192,168,0,1));
	key.dip.u6_addr32[2] = bpf_htonl(0xffff);
	key.dip.u6_addr32[3] = bpf_htonl(IPV4(1,1,1,1));
	key.sport = bpf_htons(40004);
	key.dport = bpf_htons(443);
	key.l4proto = IPPROTO_TCP;
	struct routing_result result = {};
	result.outbound = OUTBOUND_USER_DEFINED_MIN;
	result.state = STATE_ACTIVE;
	result.syn_seq = bpf_htonl(TEST_TCP_SYN_SEQ ^ 1U);
	bpf_map_update_elem(&routing_tuples_map, &key, &result, BPF_ANY);
	set_crash_state(false, CRASH_BEHAVIOR_BLOCK);
	set_routing_fallback(OUTBOUND_DIRECT, true, &one_key);
	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/direct_syn_keeps_active_new_isn")
int testcheck_direct_syn_keeps_active_new_isn(struct __sk_buff *skb)
{
	if (check_routing_ipv4_tcp(skb, (__u32)TC_ACT_UNSPEC,
				   IPV4(192,168,0,1), IPV4(1,1,1,1),
				   40004, 443))
		return TC_ACT_SHOT;
	struct tuples_key key = {};
	key.sip.u6_addr32[2] = bpf_htonl(0xffff);
	key.sip.u6_addr32[3] = bpf_htonl(IPV4(192,168,0,1));
	key.dip.u6_addr32[2] = bpf_htonl(0xffff);
	key.dip.u6_addr32[3] = bpf_htonl(IPV4(1,1,1,1));
	key.sport = bpf_htons(40004);
	key.dport = bpf_htons(443);
	key.l4proto = IPPROTO_TCP;
	struct routing_result *r =
		bpf_map_lookup_elem(&routing_tuples_map, &key);
	if (!r || r->outbound != OUTBOUND_USER_DEFINED_MIN) {
		bpf_printk("new-ISN SYN deleted the active tuple\n");
		return TC_ACT_SHOT;
	}
	return TC_ACT_OK;
}

SEC("tc/pktgen/process_metadata_is_stored")
int testpktgen_process_metadata_is_stored(struct __sk_buff *skb)
{
	return set_ipv4_tcp(skb, IPV4(192,168,0,1), IPV4(1,1,1,1), 40005, 443);
}

SEC("tc/setup/process_metadata_is_stored")
int testsetup_process_metadata_is_stored(struct __sk_buff *skb)
{
	// An unsocketed test-run skb has skb->sk == NULL; seed the test-only
	// array so the WAN-egress path sees a local process and stores its identity.
	struct pid_pname pp = {};
	__builtin_memcpy(pp.pname, "curl", 5);
	pp.pid = 12345;
	bpf_map_update_elem(&test_pid_pname_map, &zero_key, &pp, BPF_ANY);
	set_crash_state(false, CRASH_BEHAVIOR_BLOCK);
	set_outbound_connectivity(OUTBOUND_USER_DEFINED_MIN);
	set_routing_fallback(OUTBOUND_USER_DEFINED_MIN, false, &zero_key);
	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/process_metadata_is_stored")
int testcheck_process_metadata_is_stored(struct __sk_buff *skb)
{
	struct pid_pname empty_pp = {};

	bpf_map_update_elem(&test_pid_pname_map, &zero_key, &empty_pp, BPF_ANY);
	if (check_routing_ipv4_tcp(skb, TC_ACT_REDIRECT,
				   IPV4(192,168,0,1), IPV4(1,1,1,1),
				   40005, 443))
		return TC_ACT_SHOT;
	struct tuples_key key = {};
	key.sip.u6_addr32[2] = bpf_htonl(0xffff);
	key.sip.u6_addr32[3] = bpf_htonl(IPV4(192,168,0,1));
	key.dip.u6_addr32[2] = bpf_htonl(0xffff);
	key.dip.u6_addr32[3] = bpf_htonl(IPV4(1,1,1,1));
	key.sport = bpf_htons(40005);
	key.dport = bpf_htons(443);
	key.l4proto = IPPROTO_TCP;
	struct routing_result *r =
		bpf_map_lookup_elem(&routing_tuples_map, &key);
	if (!r || r->pid != 12345 || r->pname[0] != 'c' ||
	    r->pname[1] != 'u' || r->pname[2] != 'r' ||
	    r->pname[3] != 'l' || r->pname[4] != 0) {
		bpf_printk("process metadata missing from routing_result\n");
		return TC_ACT_SHOT;
	}
	return TC_ACT_OK;
}

SEC("tc/pktgen/wan_dns_key_keeps_source_port")
int testpktgen_wan_dns_key_keeps_source_port(struct __sk_buff *skb)
{
	return set_ipv4_udp(skb, IPV4(192,168,0,1), IPV4(8,8,8,8),
			    40006, 53);
}

SEC("tc/setup/wan_dns_key_keeps_source_port")
int testsetup_wan_dns_key_keeps_source_port(struct __sk_buff *skb)
{
	// No process identity needed: all WAN-egress DNS keeps the real source
	// port, so a local process cannot poison another via a shared key.
	set_crash_state(false, CRASH_BEHAVIOR_BLOCK);
	set_routing_fallback(OUTBOUND_USER_DEFINED_MIN, false, &zero_key);
	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/wan_dns_key_keeps_source_port")
int testcheck_wan_dns_key_keeps_source_port(struct __sk_buff *skb)
{
	__u32 *status_code;
	void *data = (void *)(long)skb->data;
	void *data_end = (void *)(long)skb->data_end;

	if (data + sizeof(*status_code) > data_end)
		return TC_ACT_SHOT;
	status_code = data;
	if (*status_code != TC_ACT_REDIRECT) {
		bpf_printk("WAN DNS query status=%u, want redirect\n",
			   *status_code);
		return TC_ACT_SHOT;
	}

	struct tuples_key key = {};
	key.sip.u6_addr32[2] = bpf_htonl(0xffff);
	key.sip.u6_addr32[3] = bpf_htonl(IPV4(192,168,0,1));
	key.dip.u6_addr32[2] = bpf_htonl(0xffff);
	key.dip.u6_addr32[3] = bpf_htonl(IPV4(8,8,8,8));
	key.dport = bpf_htons(53);
	key.l4proto = IPPROTO_UDP;

	key.sport = bpf_htons(40006);
	struct routing_result *r =
		bpf_map_lookup_elem(&routing_tuples_map, &key);
	if (!r || r->outbound != OUTBOUND_CONTROL_PLANE_ROUTING) {
		bpf_printk("WAN DNS tuple missing or wrong outbound\n");
		return TC_ACT_SHOT;
	}
	key.sport = 0;
	if (bpf_map_lookup_elem(&routing_tuples_map, &key)) {
		bpf_printk("WAN local DNS leaked into shared sport=0 key\n");
		return TC_ACT_SHOT;
	}
	return TC_ACT_OK;
}

SEC("tc/pktgen/synack_skips_new_connection_routing")
int testpktgen_synack_skips_new_connection_routing(struct __sk_buff *skb)
{
	return set_ipv4_tcp_synack(skb, IPV4(192,168,0,1), IPV4(1,1,1,1),
				   40007, 443);
}

SEC("tc/setup/synack_skips_new_connection_routing")
int testsetup_synack_skips_new_connection_routing(struct __sk_buff *skb)
{
	// SYN-ACK must take the established-connection path (pass-through for
	// an unknown flow), never entering route() as a new connection.
	set_crash_state(false, CRASH_BEHAVIOR_BLOCK);
	set_routing_fallback(OUTBOUND_USER_DEFINED_MIN, false, &zero_key);
	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/synack_skips_new_connection_routing")
int testcheck_synack_skips_new_connection_routing(struct __sk_buff *skb)
{
	if (check_routing_ipv4_tcp(skb, (__u32)TC_ACT_UNSPEC,
				   IPV4(192,168,0,1), IPV4(1,1,1,1),
				   40007, 443))
		return TC_ACT_SHOT;
	struct tuples_key key = {};
	key.sip.u6_addr32[2] = bpf_htonl(0xffff);
	key.sip.u6_addr32[3] = bpf_htonl(IPV4(192,168,0,1));
	key.dip.u6_addr32[2] = bpf_htonl(0xffff);
	key.dip.u6_addr32[3] = bpf_htonl(IPV4(1,1,1,1));
	key.sport = bpf_htons(40007);
	key.dport = bpf_htons(443);
	key.l4proto = IPPROTO_TCP;
	if (bpf_map_lookup_elem(&routing_tuples_map, &key)) {
		bpf_printk("SYN-ACK was misrouted as a new connection\n");
		return TC_ACT_SHOT;
	}
	return TC_ACT_OK;
}

SEC("tc/pktgen/wan_pname_matches_when_ifindex_zero")
int testpktgen_wan_pname_matches_when_ifindex_zero(struct __sk_buff *skb)
{
	return set_ipv4_tcp(skb, IPV4(192,168,0,1), IPV4(1,1,1,1), 40008, 443);
}

SEC("tc/setup/wan_pname_matches_when_ifindex_zero")
int testsetup_wan_pname_matches_when_ifindex_zero(struct __sk_buff *skb)
{
	// On a WAN-egress skb with ifindex == 0 (or any multiple of 256),
	// is_wan must still be true so pname() rules match.
	struct pid_pname pp = {};
	__builtin_memcpy(pp.pname, "curl", 5);
	pp.pid = 12345;
	bpf_map_update_elem(&test_pid_pname_map, &zero_key, &pp, BPF_ANY);

	struct match_set ms = {
		.type = MatchType_ProcessName,
		.outbound = OUTBOUND_USER_DEFINED_MIN,
	};
	__builtin_memcpy(ms.pname, "curl", 5);
	bpf_map_update_elem(&routing_map, &zero_key, &ms, BPF_ANY);
	set_outbound_connectivity(OUTBOUND_USER_DEFINED_MIN);
	set_routing_fallback(OUTBOUND_DIRECT, true, &one_key);

	set_crash_state(false, CRASH_BEHAVIOR_BLOCK);
	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/wan_pname_matches_when_ifindex_zero")
int testcheck_wan_pname_matches_when_ifindex_zero(struct __sk_buff *skb)
{
	struct pid_pname empty_pp = {};
	bpf_map_update_elem(&test_pid_pname_map, &zero_key, &empty_pp, BPF_ANY);
	return check_routing_ipv4_tcp(skb, TC_ACT_REDIRECT,
				      IPV4(192,168,0,1), IPV4(1,1,1,1),
				      40008, 443);
}

SEC("tc/pktgen/route_ifindex_32bit_and_is_wan")
int testpktgen_route_ifindex_32bit_and_is_wan(struct __sk_buff *skb)
{
	return set_ipv4_tcp(skb, IPV4(192,168,0,1), IPV4(1,1,1,1), 40009, 443);
}

SEC("tc/setup/route_ifindex_32bit_and_is_wan")
int testsetup_route_ifindex_32bit_and_is_wan(struct __sk_buff *skb)
{
	// Verify LAN (is_wan=0) with non-zero ifindex=257 does not match
	// pname(), does not match ifindex=1 via 8-bit truncation, and does
	// match full 32-bit ifindex=257.
	struct match_set ms_pname = {
		.type = MatchType_ProcessName,
		.outbound = OUTBOUND_BLOCK,
	};
	__builtin_memcpy(ms_pname.pname, "curl", 5);
	bpf_map_update_elem(&routing_map, &zero_key, &ms_pname, BPF_ANY);

	struct match_set ms_if1 = {
		.ifindex = 1,
		.type = MatchType_IfIndex,
		.outbound = OUTBOUND_BLOCK,
	};
	bpf_map_update_elem(&routing_map, &one_key, &ms_if1, BPF_ANY);

	struct match_set ms_if257 = {
		.ifindex = 257,
		.type = MatchType_IfIndex,
		.outbound = OUTBOUND_USER_DEFINED_MIN,
	};
	bpf_map_update_elem(&routing_map, &two_key, &ms_if257, BPF_ANY);
	set_routing_fallback(OUTBOUND_DIRECT, true, &three_key);

	__u32 route_flag[9] = {};
	route_flag[0] = L4ProtoType_TCP;
	route_flag[1] = IpVersionType_4;
	__builtin_memcpy(&route_flag[2], "curl", 5);
	route_flag[6] = 0;
	route_flag[7] = 257;
	route_flag[8] = 0; // LAN (is_wan = false)

	struct tuples_key five = {
		.sip = { .u6_addr32 = {0, 0, bpf_htonl(0xffff), bpf_htonl(IPV4(192,168,0,1))} },
		.dip = { .u6_addr32 = {0, 0, bpf_htonl(0xffff), bpf_htonl(IPV4(1,1,1,1))} },
		.sport = bpf_htons(40009),
		.dport = bpf_htons(443),
		.l4proto = IPPROTO_TCP,
	};
	__be32 mac_be[4] = {};

	__s64 ret = route(route_flag, &five, mac_be);
	if (ret < 0)
		return 0xff;
	return (__u8)ret;
}

SEC("tc/check/route_ifindex_32bit_and_is_wan")
int testcheck_route_ifindex_32bit_and_is_wan(struct __sk_buff *skb)
{
	__u32 *status_code;
	void *data = (void *)(long)skb->data;
	void *data_end = (void *)(long)skb->data_end;

	if (data + sizeof(*status_code) > data_end)
		return TC_ACT_SHOT;
	status_code = data;
	if (*status_code != OUTBOUND_USER_DEFINED_MIN) {
		bpf_printk("route returned %u, want %u\n",
			   *status_code, OUTBOUND_USER_DEFINED_MIN);
		return TC_ACT_SHOT;
	}
	return TC_ACT_OK;
}

SEC("tc/pktgen/utp_payload_detection")
int testpktgen_utp_payload_detection(struct __sk_buff *skb)
{
	return set_ipv4_udp_utp(skb, IPV4(192,168,0,1), IPV4(1,1,1,1),
				40010, 6881);
}

SEC("tc/setup/utp_payload_detection")
int testsetup_utp_payload_detection(struct __sk_buff *skb)
{
	// l4proto(utp) -> proxy; fallback -> must_direct
	struct match_set ms = {
		.l4proto_type = L4ProtoType_uTP,
		.type = MatchType_L4Proto,
		.outbound = OUTBOUND_USER_DEFINED_MIN,
	};
	bpf_map_update_elem(&routing_map, &zero_key, &ms, BPF_ANY);
	set_outbound_connectivity(OUTBOUND_USER_DEFINED_MIN);
	set_routing_fallback(OUTBOUND_DIRECT, true, &one_key);

	set_crash_state(false, CRASH_BEHAVIOR_BLOCK);
	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/utp_payload_detection")
int testcheck_utp_payload_detection(struct __sk_buff *skb)
{
	__u32 *status_code;
	void *data = (void *)(long)skb->data;
	void *data_end = (void *)(long)skb->data_end;

	if (data + sizeof(*status_code) > data_end)
		return TC_ACT_SHOT;
	status_code = data;
	if (*status_code != TC_ACT_REDIRECT) {
		bpf_printk("uTP packet status=%u, want redirect\n", *status_code);
		return TC_ACT_SHOT;
	}
	return TC_ACT_OK;
}

SEC("tc/pktgen/utp_like_dns_query_keeps_dns_state")
int testpktgen_utp_like_dns_query_keeps_dns_state(struct __sk_buff *skb)
{
	return set_ipv4_udp_utp(skb, IPV4(192,168,0,1), IPV4(8,8,8,8),
				40011, 53);
}

SEC("tc/setup/utp_like_dns_query_keeps_dns_state")
int testsetup_utp_like_dns_query_keeps_dns_state(struct __sk_buff *skb)
{
	// Even if a UDP/53 payload matches is_utp (setting L4ProtoType_uTP),
	// route() must still recognize ROUTE_STATE_DNS_QUERY and send it to
	// OUTBOUND_CONTROL_PLANE_ROUTING.
	set_crash_state(false, CRASH_BEHAVIOR_BLOCK);
	set_routing_fallback(OUTBOUND_USER_DEFINED_MIN, false, &zero_key);
	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/utp_like_dns_query_keeps_dns_state")
int testcheck_utp_like_dns_query_keeps_dns_state(struct __sk_buff *skb)
{
	__u32 *status_code;
	void *data = (void *)(long)skb->data;
	void *data_end = (void *)(long)skb->data_end;

	if (data + sizeof(*status_code) > data_end)
		return TC_ACT_SHOT;
	status_code = data;
	if (*status_code != TC_ACT_REDIRECT) {
		bpf_printk("uTP-like DNS status=%u, want redirect\n", *status_code);
		return TC_ACT_SHOT;
	}

	struct tuples_key key = {};
	key.sip.u6_addr32[2] = bpf_htonl(0xffff);
	key.sip.u6_addr32[3] = bpf_htonl(IPV4(192,168,0,1));
	key.dip.u6_addr32[2] = bpf_htonl(0xffff);
	key.dip.u6_addr32[3] = bpf_htonl(IPV4(8,8,8,8));
	key.sport = bpf_htons(40011);
	key.dport = bpf_htons(53);
	key.l4proto = IPPROTO_UDP;

	struct routing_result *r =
		bpf_map_lookup_elem(&routing_tuples_map, &key);
	if (!r || r->outbound != OUTBOUND_CONTROL_PLANE_ROUTING) {
		bpf_printk("uTP-like DNS lost ROUTE_STATE_DNS_QUERY\n");
		return TC_ACT_SHOT;
	}
	return TC_ACT_OK;
}

static __always_inline void
fill_test_v4_frag_key(struct frag_key *key, __u32 saddr, __u32 daddr,
		      __u16 frag_id, __u8 l4proto)
{
	__builtin_memset(key, 0, sizeof(*key));
	key->sip.u6_addr32[2] = bpf_htonl(0xffff);
	key->sip.u6_addr32[3] = bpf_htonl(saddr);
	key->dip.u6_addr32[2] = bpf_htonl(0xffff);
	key->dip.u6_addr32[3] = bpf_htonl(daddr);
	key->frag_id = frag_id;
	key->l4proto = l4proto;
}

static __always_inline void
fill_test_v6_frag_key(struct frag_key *key, const __be32 saddr[4],
		      const __be32 daddr[4], __u32 frag_id)
{
	__builtin_memset(key, 0, sizeof(*key));
	__builtin_memcpy(&key->sip, saddr, 16);
	__builtin_memcpy(&key->dip, daddr, 16);
	key->frag_id = frag_id;
	key->l4proto = 0;
}

static __always_inline int
check_status_only(struct __sk_buff *skb, __u32 expected_status)
{
	__u32 *status_code;
	void *data = (void *)(long)skb->data;
	void *data_end = (void *)(long)skb->data_end;

	if (data + sizeof(*status_code) > data_end)
		return TC_ACT_SHOT;
	status_code = data;
	if (*status_code != expected_status) {
		bpf_printk("status=%u, want %u\n", *status_code, expected_status);
		return TC_ACT_SHOT;
	}
	return TC_ACT_OK;
}

SEC("tc/pktgen/frag_v4_first_block_records")
int testpktgen_frag_v4_first_block_records(struct __sk_buff *skb)
{
	return set_ipv4_udp_frag(skb, IPV4(192,168,10,1), IPV4(10,0,0,1),
				 41001, 5353, 0x1101, 0x2000);
}

SEC("tc/setup/frag_v4_first_block_records")
int testsetup_frag_v4_first_block_records(struct __sk_buff *skb)
{
	set_crash_state(false, CRASH_BEHAVIOR_BLOCK);
	set_routing_fallback(OUTBOUND_BLOCK, true, &zero_key);
	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/frag_v4_first_block_records")
int testcheck_frag_v4_first_block_records(struct __sk_buff *skb)
{
	if (check_status_only(skb, TC_ACT_SHOT) != TC_ACT_OK)
		return TC_ACT_SHOT;
	struct frag_key key;

	fill_test_v4_frag_key(&key, IPV4(192,168,10,1), IPV4(10,0,0,1),
			      0x1101, IPPROTO_UDP);
	struct frag_verdict *v = bpf_map_lookup_elem(&frag_verdict_map, &key);

	if (!v || v->verdict != TC_ACT_SHOT || v->ktime_ns == 0)
		return TC_ACT_SHOT;
	return TC_ACT_OK;
}

SEC("tc/pktgen/frag_v4_first_redirect_records")
int testpktgen_frag_v4_first_redirect_records(struct __sk_buff *skb)
{
	return set_ipv4_udp_frag(skb, IPV4(192,168,10,2), IPV4(10,0,0,2),
				 41002, 5353, 0x1102, 0x2000);
}

SEC("tc/setup/frag_v4_first_redirect_records")
int testsetup_frag_v4_first_redirect_records(struct __sk_buff *skb)
{
	set_crash_state(false, CRASH_BEHAVIOR_BLOCK);
	set_outbound_connectivity(OUTBOUND_USER_DEFINED_MIN);
	set_routing_fallback(OUTBOUND_USER_DEFINED_MIN, false, &zero_key);
	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/frag_v4_first_redirect_records")
int testcheck_frag_v4_first_redirect_records(struct __sk_buff *skb)
{
	if (check_status_only(skb, TC_ACT_REDIRECT) != TC_ACT_OK)
		return TC_ACT_SHOT;
	struct frag_key key;

	fill_test_v4_frag_key(&key, IPV4(192,168,10,2), IPV4(10,0,0,2),
			      0x1102, IPPROTO_UDP);
	struct frag_verdict *v = bpf_map_lookup_elem(&frag_verdict_map, &key);

	if (!v || v->verdict != TC_ACT_REDIRECT || v->ktime_ns == 0)
		return TC_ACT_SHOT;
	return TC_ACT_OK;
}

SEC("tc/pktgen/frag_v4_first_direct_clears_stale")
int testpktgen_frag_v4_first_direct_clears_stale(struct __sk_buff *skb)
{
	return set_ipv4_udp_frag(skb, IPV4(192,168,10,3), IPV4(10,0,0,3),
				 41003, 5353, 0x1103, 0x2000);
}

SEC("tc/setup/frag_v4_first_direct_clears_stale")
int testsetup_frag_v4_first_direct_clears_stale(struct __sk_buff *skb)
{
	struct frag_key key;
	struct frag_verdict stale = {
		.verdict = TC_ACT_SHOT,
		.ktime_ns = bpf_ktime_get_ns(),
	};

	fill_test_v4_frag_key(&key, IPV4(192,168,10,3), IPV4(10,0,0,3),
			      0x1103, IPPROTO_UDP);
	bpf_map_update_elem(&frag_verdict_map, &key, &stale, BPF_ANY);

	set_crash_state(false, CRASH_BEHAVIOR_BLOCK);
	set_routing_fallback(OUTBOUND_DIRECT, true, &zero_key);
	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/frag_v4_first_direct_clears_stale")
int testcheck_frag_v4_first_direct_clears_stale(struct __sk_buff *skb)
{
	if (check_status_only(skb, (__u32)TC_ACT_UNSPEC) != TC_ACT_OK)
		return TC_ACT_SHOT;
	struct frag_key key;

	fill_test_v4_frag_key(&key, IPV4(192,168,10,3), IPV4(10,0,0,3),
			      0x1103, IPPROTO_UDP);
	if (bpf_map_lookup_elem(&frag_verdict_map, &key) != NULL)
		return TC_ACT_SHOT;
	return TC_ACT_OK;
}

SEC("tc/pktgen/frag_v4_trailing_condemned_drops")
int testpktgen_frag_v4_trailing_condemned_drops(struct __sk_buff *skb)
{
	return set_ipv4_udp_frag(skb, IPV4(192,168,10,4), IPV4(10,0,0,4),
				 0, 0, 0x1104, 0x0001);
}

SEC("tc/setup/frag_v4_trailing_condemned_drops")
int testsetup_frag_v4_trailing_condemned_drops(struct __sk_buff *skb)
{
	struct frag_key key;
	struct frag_verdict val = {
		.verdict = TC_ACT_REDIRECT,
		.ktime_ns = bpf_ktime_get_ns(),
	};

	fill_test_v4_frag_key(&key, IPV4(192,168,10,4), IPV4(10,0,0,4),
			      0x1104, IPPROTO_UDP);
	bpf_map_update_elem(&frag_verdict_map, &key, &val, BPF_ANY);

	set_crash_state(false, CRASH_BEHAVIOR_BLOCK);
	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/frag_v4_trailing_condemned_drops")
int testcheck_frag_v4_trailing_condemned_drops(struct __sk_buff *skb)
{
	return check_status_only(skb, TC_ACT_SHOT);
}

SEC("tc/pktgen/frag_v4_trailing_uncondemned_passes")
int testpktgen_frag_v4_trailing_uncondemned_passes(struct __sk_buff *skb)
{
	return set_ipv4_udp_frag(skb, IPV4(192,168,10,5), IPV4(10,0,0,5),
				 0, 0, 0x1105, 0x0001);
}

SEC("tc/setup/frag_v4_trailing_uncondemned_passes")
int testsetup_frag_v4_trailing_uncondemned_passes(struct __sk_buff *skb)
{
	struct frag_key key;
	struct frag_verdict val = {
		.verdict = TC_ACT_SHOT,
		.ktime_ns = bpf_ktime_get_ns(),
	};

	fill_test_v4_frag_key(&key, IPV4(192,168,10,5), IPV4(10,0,0,5),
			      0x11FF, IPPROTO_UDP);
	bpf_map_update_elem(&frag_verdict_map, &key, &val, BPF_ANY);

	set_crash_state(false, CRASH_BEHAVIOR_BLOCK);
	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/frag_v4_trailing_uncondemned_passes")
int testcheck_frag_v4_trailing_uncondemned_passes(struct __sk_buff *skb)
{
	return check_status_only(skb, (__u32)TC_ACT_UNSPEC);
}

SEC("tc/pktgen/frag_v4_trailing_expired_passes")
int testpktgen_frag_v4_trailing_expired_passes(struct __sk_buff *skb)
{
	return set_ipv4_udp_frag(skb, IPV4(192,168,10,6), IPV4(10,0,0,6),
				 0, 0, 0x1106, 0x0001);
}

SEC("tc/setup/frag_v4_trailing_expired_passes")
int testsetup_frag_v4_trailing_expired_passes(struct __sk_buff *skb)
{
	struct frag_key key;
	struct frag_verdict val = {
		.verdict = TC_ACT_SHOT,
		.ktime_ns = bpf_ktime_get_ns() - FRAG_VERDICT_TTL_NS - 1000000000ULL,
	};

	fill_test_v4_frag_key(&key, IPV4(192,168,10,6), IPV4(10,0,0,6),
			      0x1106, IPPROTO_UDP);
	bpf_map_update_elem(&frag_verdict_map, &key, &val, BPF_ANY);

	set_crash_state(false, CRASH_BEHAVIOR_BLOCK);
	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/frag_v4_trailing_expired_passes")
int testcheck_frag_v4_trailing_expired_passes(struct __sk_buff *skb)
{
	return check_status_only(skb, (__u32)TC_ACT_UNSPEC);
}

SEC("tc/pktgen/frag_v6_first_redirect_records")
int testpktgen_frag_v6_first_redirect_records(struct __sk_buff *skb)
{
	__be32 sip[4] = { bpf_htonl(0x20010db8), 0, 0, bpf_htonl(0x1) };
	__be32 dip[4] = { bpf_htonl(0x20010db8), 0, 0, bpf_htonl(0x101) };

	return set_ipv6_udp_frag(skb, sip, dip, 41007, 5353,
				 0x22010001U, 0x0001, IPPROTO_UDP);
}

SEC("tc/setup/frag_v6_first_redirect_records")
int testsetup_frag_v6_first_redirect_records(struct __sk_buff *skb)
{
	set_crash_state(false, CRASH_BEHAVIOR_BLOCK);
	set_outbound_connectivity(OUTBOUND_USER_DEFINED_MIN);
	set_routing_fallback(OUTBOUND_USER_DEFINED_MIN, false, &zero_key);
	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/frag_v6_first_redirect_records")
int testcheck_frag_v6_first_redirect_records(struct __sk_buff *skb)
{
	if (check_status_only(skb, TC_ACT_REDIRECT) != TC_ACT_OK)
		return TC_ACT_SHOT;
	__be32 sip[4] = { bpf_htonl(0x20010db8), 0, 0, bpf_htonl(0x1) };
	__be32 dip[4] = { bpf_htonl(0x20010db8), 0, 0, bpf_htonl(0x101) };
	struct frag_key key;

	fill_test_v6_frag_key(&key, sip, dip, 0x22010001U);
	struct frag_verdict *v = bpf_map_lookup_elem(&frag_verdict_map, &key);

	if (!v || v->verdict != TC_ACT_REDIRECT || v->ktime_ns == 0)
		return TC_ACT_SHOT;
	return TC_ACT_OK;
}

SEC("tc/pktgen/frag_v6_trailing_condemned_drops")
int testpktgen_frag_v6_trailing_condemned_drops(struct __sk_buff *skb)
{
	__be32 sip[4] = { bpf_htonl(0x20010db8), 0, 0, bpf_htonl(0x2) };
	__be32 dip[4] = { bpf_htonl(0x20010db8), 0, 0, bpf_htonl(0x102) };

	/* Use IPPROTO_DSTOPTS as Fragment nexthdr to confirm RFC 8200 matches
	 * on (sip, dip, identification) with l4proto == 0.
	 */
	return set_ipv6_udp_frag(skb, sip, dip, 0, 0,
				 0x22010002U, 0x0008, IPPROTO_DSTOPTS);
}

SEC("tc/setup/frag_v6_trailing_condemned_drops")
int testsetup_frag_v6_trailing_condemned_drops(struct __sk_buff *skb)
{
	__be32 sip[4] = { bpf_htonl(0x20010db8), 0, 0, bpf_htonl(0x2) };
	__be32 dip[4] = { bpf_htonl(0x20010db8), 0, 0, bpf_htonl(0x102) };
	struct frag_key key;
	struct frag_verdict val = {
		.verdict = TC_ACT_SHOT,
		.ktime_ns = bpf_ktime_get_ns(),
	};

	fill_test_v6_frag_key(&key, sip, dip, 0x22010002U);
	bpf_map_update_elem(&frag_verdict_map, &key, &val, BPF_ANY);

	set_crash_state(false, CRASH_BEHAVIOR_BLOCK);
	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/frag_v6_trailing_condemned_drops")
int testcheck_frag_v6_trailing_condemned_drops(struct __sk_buff *skb)
{
	return check_status_only(skb, TC_ACT_SHOT);
}

static __always_inline void
set_domain_bitmap_bit0(void *map, __u32 daddr)
{
	__be32 key[4] = { 0, 0, bpf_htonl(0xffff), bpf_htonl(daddr) };
	struct domain_routing val = {};

	val.bitmap[0] = 1U;
	bpf_map_update_elem(map, key, &val, BPF_ANY);
}

static __always_inline int
check_udp_outbound(struct __sk_buff *skb, __u32 expected_status,
		   __u32 saddr, __u32 daddr, __u16 sport, __u16 dport,
		   __u8 expected_outbound)
{
	if (check_status_only(skb, expected_status) != TC_ACT_OK)
		return TC_ACT_SHOT;
	struct tuples_key key = {};

	key.sip.u6_addr32[2] = bpf_htonl(0xffff);
	key.sip.u6_addr32[3] = bpf_htonl(saddr);
	key.dip.u6_addr32[2] = bpf_htonl(0xffff);
	key.dip.u6_addr32[3] = bpf_htonl(daddr);
	key.sport = bpf_htons(sport);
	key.dport = bpf_htons(dport);
	key.l4proto = IPPROTO_UDP;

	struct routing_result *r =
		bpf_map_lookup_elem(&routing_tuples_map, &key);

	if (!r || r->outbound != expected_outbound) {
		bpf_printk("udp outbound=%u, want %u\n",
			   r ? r->outbound : 0xff, expected_outbound);
		return TC_ACT_SHOT;
	}
	return TC_ACT_OK;
}

SEC("tc/pktgen/quic_long_hdr_domain_bump_punts")
int testpktgen_quic_long_hdr_domain_bump_punts(struct __sk_buff *skb)
{
	return set_ipv4_udp_payload8(skb, IPV4(192,168,20,1), IPV4(10,1,0,1),
				     42001, 443, 0xc0);
}

SEC("tc/setup/quic_long_hdr_domain_bump_punts")
int testsetup_quic_long_hdr_domain_bump_punts(struct __sk_buff *skb)
{
	struct match_set ms = {
		.type = MatchType_DomainSet,
		.outbound = OUTBOUND_USER_DEFINED_MIN,
	};

	bpf_map_update_elem(&routing_map, &zero_key, &ms, BPF_ANY);
	set_outbound_connectivity(OUTBOUND_USER_DEFINED_MIN);
	set_routing_fallback(OUTBOUND_DIRECT, true, &one_key);
	set_domain_bitmap_bit0(&domain_bump_map, IPV4(10,1,0,1));

	set_crash_state(false, CRASH_BEHAVIOR_BLOCK);
	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/quic_long_hdr_domain_bump_punts")
int testcheck_quic_long_hdr_domain_bump_punts(struct __sk_buff *skb)
{
	return check_udp_outbound(skb, TC_ACT_REDIRECT,
				  IPV4(192,168,20,1), IPV4(10,1,0,1),
				  42001, 443, OUTBOUND_CONTROL_PLANE_ROUTING);
}

SEC("tc/pktgen/non_quic_udp_skips_domain_bump_direct")
int testpktgen_non_quic_udp_skips_domain_bump_direct(struct __sk_buff *skb)
{
	return set_ipv4_udp_payload8(skb, IPV4(192,168,20,2), IPV4(10,1,0,2),
				     42002, 443, 0x40);
}

SEC("tc/setup/non_quic_udp_skips_domain_bump_direct")
int testsetup_non_quic_udp_skips_domain_bump_direct(struct __sk_buff *skb)
{
	struct match_set ms = {
		.type = MatchType_DomainSet,
		.outbound = OUTBOUND_USER_DEFINED_MIN,
	};

	bpf_map_update_elem(&routing_map, &zero_key, &ms, BPF_ANY);
	set_outbound_connectivity(OUTBOUND_USER_DEFINED_MIN);
	set_routing_fallback(OUTBOUND_DIRECT, true, &one_key);
	set_domain_bitmap_bit0(&domain_bump_map, IPV4(10,1,0,2));

	set_crash_state(false, CRASH_BEHAVIOR_BLOCK);
	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/non_quic_udp_skips_domain_bump_direct")
int testcheck_non_quic_udp_skips_domain_bump_direct(struct __sk_buff *skb)
{
	return check_udp_outbound(skb, (__u32)TC_ACT_UNSPEC,
				  IPV4(192,168,20,2), IPV4(10,1,0,2),
				  42002, 443, OUTBOUND_DIRECT);
}

SEC("tc/pktgen/non_quic_udp_short_payload_skips_domain_bump")
int testpktgen_non_quic_udp_short_payload_skips_domain_bump(struct __sk_buff *skb)
{
	return set_ipv4_udp(skb, IPV4(192,168,20,3), IPV4(10,1,0,3),
			    42003, 443);
}

SEC("tc/setup/non_quic_udp_short_payload_skips_domain_bump")
int testsetup_non_quic_udp_short_payload_skips_domain_bump(struct __sk_buff *skb)
{
	struct match_set ms = {
		.type = MatchType_DomainSet,
		.outbound = OUTBOUND_USER_DEFINED_MIN,
	};

	bpf_map_update_elem(&routing_map, &zero_key, &ms, BPF_ANY);
	set_outbound_connectivity(OUTBOUND_USER_DEFINED_MIN);
	set_routing_fallback(OUTBOUND_DIRECT, true, &one_key);
	set_domain_bitmap_bit0(&domain_bump_map, IPV4(10,1,0,3));

	set_crash_state(false, CRASH_BEHAVIOR_BLOCK);
	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/non_quic_udp_short_payload_skips_domain_bump")
int testcheck_non_quic_udp_short_payload_skips_domain_bump(struct __sk_buff *skb)
{
	return check_udp_outbound(skb, (__u32)TC_ACT_UNSPEC,
				  IPV4(192,168,20,3), IPV4(10,1,0,3),
				  42003, 443, OUTBOUND_DIRECT);
}

SEC("tc/pktgen/non_quic_udp_keeps_unambiguous_domain_routing")
int testpktgen_non_quic_udp_keeps_unambiguous_domain_routing(struct __sk_buff *skb)
{
	return set_ipv4_udp_payload8(skb, IPV4(192,168,20,4), IPV4(10,1,0,4),
				     42004, 443, 0x40);
}

SEC("tc/setup/non_quic_udp_keeps_unambiguous_domain_routing")
int testsetup_non_quic_udp_keeps_unambiguous_domain_routing(struct __sk_buff *skb)
{
	struct match_set ms = {
		.type = MatchType_DomainSet,
		.outbound = OUTBOUND_USER_DEFINED_MIN,
	};

	bpf_map_update_elem(&routing_map, &zero_key, &ms, BPF_ANY);
	set_outbound_connectivity(OUTBOUND_USER_DEFINED_MIN);
	set_routing_fallback(OUTBOUND_DIRECT, true, &one_key);
	set_domain_bitmap_bit0(&domain_routing_map, IPV4(10,1,0,4));

	set_crash_state(false, CRASH_BEHAVIOR_BLOCK);
	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/non_quic_udp_keeps_unambiguous_domain_routing")
int testcheck_non_quic_udp_keeps_unambiguous_domain_routing(struct __sk_buff *skb)
{
	return check_udp_outbound(skb, TC_ACT_REDIRECT,
				  IPV4(192,168,20,4), IPV4(10,1,0,4),
				  42004, 443, OUTBOUND_USER_DEFINED_MIN);
}

SEC("tc/pktgen/non_quic_udp_negated_domain_bump_matches_userspace")
int testpktgen_non_quic_udp_negated_domain_bump_matches_userspace(struct __sk_buff *skb)
{
	return set_ipv4_udp_payload8(skb, IPV4(192,168,20,5), IPV4(10,1,0,5),
				     42005, 443, 0x40);
}

SEC("tc/setup/non_quic_udp_negated_domain_bump_matches_userspace")
int testsetup_non_quic_udp_negated_domain_bump_matches_userspace(struct __sk_buff *skb)
{
	struct match_set ms = {
		.type = MatchType_DomainSet,
		.not = true,
		.outbound = OUTBOUND_DIRECT,
		.must = true,
	};

	bpf_map_update_elem(&routing_map, &zero_key, &ms, BPF_ANY);
	set_outbound_connectivity(OUTBOUND_DIRECT);
	set_routing_fallback(OUTBOUND_USER_DEFINED_MIN, false, &one_key);
	set_domain_bitmap_bit0(&domain_bump_map, IPV4(10,1,0,5));

	set_crash_state(false, CRASH_BEHAVIOR_BLOCK);
	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/non_quic_udp_negated_domain_bump_matches_userspace")
int testcheck_non_quic_udp_negated_domain_bump_matches_userspace(struct __sk_buff *skb)
{
	return check_udp_outbound(skb, (__u32)TC_ACT_UNSPEC,
				  IPV4(192,168,20,5), IPV4(10,1,0,5),
				  42005, 443, OUTBOUND_DIRECT);
}

SEC("tc/pktgen/listener_idx_marker_ipv6_word2")
int testpktgen_listener_idx_marker_ipv6_word2(struct __sk_buff *skb)
{
	return set_ipv4_udp(skb, IPV4(192,168,30,1), IPV4(10,2,0,1),
			    43001, 443);
}

SEC("tc/setup/listener_idx_marker_ipv6_word2")
int testsetup_listener_idx_marker_ipv6_word2(struct __sk_buff *skb)
{
	struct tuples_key a = {
		.sip = { .u6_addr32 = { bpf_htonl(0x20010db8), 0, bpf_htonl(0x1), bpf_htonl(0x1) } },
		.dip = { .u6_addr32 = { bpf_htonl(0x20010db8), 0, bpf_htonl(0x2), bpf_htonl(0x1) } },
		.sport = bpf_htons(12345),
		.dport = bpf_htons(443),
		.l4proto = IPPROTO_UDP,
	};
	struct tuples_key b = a;

	b.dip.u6_addr32[2] = bpf_htonl(0x3);
	__u32 ma = listener_index_marker(&a, 4);
	__u32 mb = listener_index_marker(&b, 4);

	if ((ma & ~3U) != LISTENER_IDX_MARKER || (mb & ~3U) != LISTENER_IDX_MARKER)
		return TC_ACT_SHOT;
	if (ma == mb)
		return TC_ACT_SHOT;
	/* Deterministic across calls. */
	if (ma != listener_index_marker(&a, 4))
		return TC_ACT_SHOT;
	return TC_ACT_OK;
}

SEC("tc/check/listener_idx_marker_ipv6_word2")
int testcheck_listener_idx_marker_ipv6_word2(struct __sk_buff *skb)
{
	return check_status_only(skb, TC_ACT_OK);
}

static __always_inline void set_routing_epoch_meta(__u32 slot, __u32 len)
{
	bpf_map_update_elem(&routing_meta_map, &slot, &len, BPF_ANY);
}

static __always_inline void set_active_routing_epoch(__u32 slot)
{
	bpf_map_update_elem(&active_routing_epoch_map, &zero_key, &slot,
			    BPF_ANY);
}

SEC("tc/pktgen/routing_epoch_slot1_rules_and_lpm")
int testpktgen_routing_epoch_slot1_rules_and_lpm(struct __sk_buff *skb)
{
	return set_ipv4_udp(skb, IPV4(192,168,31,1), IPV4(10,3,0,1),
			    44001, 443);
}

SEC("tc/setup/routing_epoch_slot1_rules_and_lpm")
int testsetup_routing_epoch_slot1_rules_and_lpm(struct __sk_buff *skb)
{
	/* Slot 0 blocks and leaves LPM index 1 unset; slot 1 populates index 1.
	 * Omitting the slot-1 LPM offset fails the lookup with -EFAULT.
	 */
	set_routing_fallback(OUTBOUND_BLOCK, true, &zero_key);
	set_routing_epoch_meta(0, 1);

	struct match_set ms = {
		.type = MatchType_IpSet,
		.index = 1,
		.not = true,
		.outbound = OUTBOUND_DIRECT,
		.must = true,
	};
	__u32 slot1_k0 = MAX_MATCH_SET_LEN;
	__u32 slot1_k1 = MAX_MATCH_SET_LEN + 1;

	bpf_map_update_elem(&routing_map, &slot1_k0, &ms, BPF_ANY);
	set_routing_fallback(OUTBOUND_BLOCK, true, &slot1_k1);
	set_routing_epoch_meta(1, 2);
	set_active_routing_epoch(1);

	set_crash_state(false, CRASH_BEHAVIOR_BLOCK);
	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/routing_epoch_slot1_rules_and_lpm")
int testcheck_routing_epoch_slot1_rules_and_lpm(struct __sk_buff *skb)
{
	set_active_routing_epoch(0);
	set_routing_epoch_meta(0, MAX_MATCH_SET_LEN);
	set_routing_epoch_meta(1, MAX_MATCH_SET_LEN);
	return check_udp_outbound(skb, (__u32)TC_ACT_UNSPEC,
				  IPV4(192,168,31,1), IPV4(10,3,0,1),
				  44001, 443, OUTBOUND_DIRECT);
}

SEC("tc/pktgen/routing_epoch_slot1_domain_bitmap")
int testpktgen_routing_epoch_slot1_domain_bitmap(struct __sk_buff *skb)
{
	return set_ipv4_udp(skb, IPV4(192,168,31,2), IPV4(10,3,0,2),
			    44002, 443);
}

SEC("tc/setup/routing_epoch_slot1_domain_bitmap")
int testsetup_routing_epoch_slot1_domain_bitmap(struct __sk_buff *skb)
{
	/* Slot 0 blocks; slot 1 uses slot-local domain bitmap bit 0 -> direct. */
	set_routing_fallback(OUTBOUND_BLOCK, true, &zero_key);
	set_routing_epoch_meta(0, 1);

	struct match_set ms = {
		.type = MatchType_DomainSet,
		.outbound = OUTBOUND_DIRECT,
		.must = true,
	};
	__u32 slot1_k0 = MAX_MATCH_SET_LEN;
	__u32 slot1_k1 = MAX_MATCH_SET_LEN + 1;

	bpf_map_update_elem(&routing_map, &slot1_k0, &ms, BPF_ANY);
	set_routing_fallback(OUTBOUND_BLOCK, true, &slot1_k1);
	set_routing_epoch_meta(1, 2);
	set_domain_bitmap_bit0(&domain_routing_map, IPV4(10,3,0,2));
	set_active_routing_epoch(1);

	set_crash_state(false, CRASH_BEHAVIOR_BLOCK);
	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/routing_epoch_slot1_domain_bitmap")
int testcheck_routing_epoch_slot1_domain_bitmap(struct __sk_buff *skb)
{
	set_active_routing_epoch(0);
	set_routing_epoch_meta(0, MAX_MATCH_SET_LEN);
	set_routing_epoch_meta(1, MAX_MATCH_SET_LEN);
	return check_udp_outbound(skb, (__u32)TC_ACT_UNSPEC,
				  IPV4(192,168,31,2), IPV4(10,3,0,2),
				  44002, 443, OUTBOUND_DIRECT);
}

SEC("tc/pktgen/routing_epoch_lpm_index_oob_drops")
int testpktgen_routing_epoch_lpm_index_oob_drops(struct __sk_buff *skb)
{
	return set_ipv4_udp(skb, IPV4(192,168,31,3), IPV4(10,3,0,3),
			    44003, 443);
}

SEC("tc/setup/routing_epoch_lpm_index_oob_drops")
int testsetup_routing_epoch_lpm_index_oob_drops(struct __sk_buff *skb)
{
	struct match_set ms = {
		.type = MatchType_IpSet,
		.index = MAX_LPM_SLOT_LEN,
		.outbound = OUTBOUND_DIRECT,
		.must = true,
	};

	bpf_map_update_elem(&routing_map, &zero_key, &ms, BPF_ANY);
	set_routing_epoch_meta(0, 1);
	set_active_routing_epoch(0);

	set_crash_state(false, CRASH_BEHAVIOR_BLOCK);
	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/routing_epoch_lpm_index_oob_drops")
int testcheck_routing_epoch_lpm_index_oob_drops(struct __sk_buff *skb)
{
	set_active_routing_epoch(0);
	set_routing_epoch_meta(0, MAX_MATCH_SET_LEN);
	return check_status_only(skb, TC_ACT_SHOT);
}
