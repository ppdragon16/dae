// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>

//go:build exclude

#define IP4_HLEN sizeof(struct iphdr)
#define IP6_HLEN sizeof(struct ipv6hdr)
#define TCP_HLEN sizeof(struct tcphdr)

#define OUTBOUND_USER_DEFINED_MIN 2

#define IPV4(a, b, c, d) (((a) << 24) | ((b) << 16) | ((c) << 8) | (d))

#define TEST_TCP_SYN_SEQ 0x12345678U

static const __u32 one_key = 1;
static const __u32 two_key = 2;
static const __u32 three_key = 3;
static const __u32 four_key = 4;

static __always_inline int
set_ipv4_tcp(struct __sk_buff *skb,
	     __u32 saddr, __u32 daddr,
	     __u16 sport, __u16 dport)
{
	bpf_skb_change_tail(skb, ETH_HLEN + IP4_HLEN + TCP_HLEN, 0);

	void *data = (void *)(long)skb->data;
	void *data_end = (void *)(long)skb->data_end;

	struct ethhdr *eth = data;
	if ((void *)(eth + 1) > data_end) {
		bpf_printk("data + sizeof(*eth) > data_end\n");
		return TC_ACT_SHOT;
	}
	eth->h_dest[0] = 0x0;
	eth->h_dest[1] = 0x1;
	eth->h_dest[2] = 0x2;
	eth->h_dest[3] = 0x3;
	eth->h_dest[4] = 0x4;
	eth->h_dest[5] = 0x5;
	eth->h_source[0] = 0x6;
	eth->h_source[1] = 0x7;
	eth->h_source[2] = 0x8;
	eth->h_source[3] = 0x9;
	eth->h_source[4] = 0xa;
	eth->h_source[5] = 0xb;
	eth->h_proto = bpf_htons(ETH_P_IP);

	struct iphdr *ip = data + ETH_HLEN;
	if ((void *)(ip + 1) > data_end) {
		bpf_printk("data + sizeof(*ip) > data_end\n");
		return TC_ACT_SHOT;
	}
	ip->ihl = 5;
	ip->version = 4;
	ip->protocol = IPPROTO_TCP;
	ip->saddr = bpf_htonl(saddr);
	ip->daddr = bpf_htonl(daddr);
	ip->tos = 4 << 2;

	struct tcphdr *tcp = data + ETH_HLEN + IP4_HLEN;
	if ((void *)(tcp + 1) > data_end) {
		bpf_printk("data + sizeof(*tcp) > data_end\n");
		return TC_ACT_SHOT;
	}
	tcp->source = bpf_htons(sport);
	tcp->dest = bpf_htons(dport);
	tcp->seq = bpf_htonl(TEST_TCP_SYN_SEQ);
	tcp->syn = 1;

	return TC_ACT_OK;
}

// set_ipv4_udp generates a minimal IPv4 UDP packet.
static __always_inline int
set_ipv4_udp(struct __sk_buff *skb,
	     __u32 saddr, __u32 daddr,
	     __u16 sport, __u16 dport)
{
	bpf_skb_change_tail(skb, ETH_HLEN + IP4_HLEN + sizeof(struct udphdr), 0);

	void *data = (void *)(long)skb->data;
	void *data_end = (void *)(long)skb->data_end;

	struct ethhdr *eth = data;
	if ((void *)(eth + 1) > data_end) {
		bpf_printk("data + sizeof(*eth) > data_end\n");
		return TC_ACT_SHOT;
	}
	eth->h_dest[0] = 0x0;
	eth->h_dest[1] = 0x1;
	eth->h_dest[2] = 0x2;
	eth->h_dest[3] = 0x3;
	eth->h_dest[4] = 0x4;
	eth->h_dest[5] = 0x5;
	eth->h_source[0] = 0x6;
	eth->h_source[1] = 0x7;
	eth->h_source[2] = 0x8;
	eth->h_source[3] = 0x9;
	eth->h_source[4] = 0xa;
	eth->h_source[5] = 0xb;
	eth->h_proto = bpf_htons(ETH_P_IP);

	struct iphdr *ip = data + ETH_HLEN;
	if ((void *)(ip + 1) > data_end) {
		bpf_printk("data + sizeof(*ip) > data_end\n");
		return TC_ACT_SHOT;
	}
	ip->ihl = 5;
	ip->version = 4;
	ip->protocol = IPPROTO_UDP;
	ip->saddr = bpf_htonl(saddr);
	ip->daddr = bpf_htonl(daddr);
	ip->tos = 4 << 2;

	struct udphdr *udp = data + ETH_HLEN + IP4_HLEN;
	if ((void *)(udp + 1) > data_end) {
		bpf_printk("data + sizeof(*udp) > data_end\n");
		return TC_ACT_SHOT;
	}
	udp->source = bpf_htons(sport);
	udp->dest = bpf_htons(dport);
	udp->len = bpf_htons(sizeof(*udp));

	return TC_ACT_OK;
}

// set_ipv4_udp_utp generates an IPv4 UDP packet carrying a 20-byte BEP-29 uTP
// ST_SYN header (version=1, type=4, extension=0, timestamp_diff=0).
static __always_inline int
set_ipv4_udp_utp(struct __sk_buff *skb,
		 __u32 saddr, __u32 daddr,
		 __u16 sport, __u16 dport)
{
	__u32 udp_off = ETH_HLEN + IP4_HLEN;
	__u32 payload_off = udp_off + sizeof(struct udphdr);
	__u32 total_len = payload_off + 20;

	bpf_skb_change_tail(skb, total_len, 0);

	void *data = (void *)(long)skb->data;
	void *data_end = (void *)(long)skb->data_end;

	struct ethhdr *eth = data;
	if ((void *)(eth + 1) > data_end)
		return TC_ACT_SHOT;
	eth->h_dest[0] = 0x0;
	eth->h_dest[1] = 0x1;
	eth->h_dest[2] = 0x2;
	eth->h_dest[3] = 0x3;
	eth->h_dest[4] = 0x4;
	eth->h_dest[5] = 0x5;
	eth->h_source[0] = 0x6;
	eth->h_source[1] = 0x7;
	eth->h_source[2] = 0x8;
	eth->h_source[3] = 0x9;
	eth->h_source[4] = 0xa;
	eth->h_source[5] = 0xb;
	eth->h_proto = bpf_htons(ETH_P_IP);

	struct iphdr *ip = data + ETH_HLEN;
	if ((void *)(ip + 1) > data_end)
		return TC_ACT_SHOT;
	ip->ihl = 5;
	ip->version = 4;
	ip->protocol = IPPROTO_UDP;
	ip->saddr = bpf_htonl(saddr);
	ip->daddr = bpf_htonl(daddr);
	ip->tos = 4 << 2;

	struct udphdr *udp = data + udp_off;
	if ((void *)(udp + 1) > data_end)
		return TC_ACT_SHOT;
	udp->source = bpf_htons(sport);
	udp->dest = bpf_htons(dport);
	udp->len = bpf_htons(sizeof(*udp) + 20);

	__u8 *utp = data + payload_off;
	if ((void *)(utp + 20) > data_end)
		return TC_ACT_SHOT;
	__builtin_memset(utp, 0, 20);
	utp[0] = (4 << 4) | 1; // ST_SYN, version 1
	utp[1] = 0;            // no extensions
	// bytes 8..11 (timestamp_difference_microseconds) remain 0

	return TC_ACT_OK;
}

// set_ipv4_tcp_established generates a mid-stream TCP packet (no SYN): the
// datapath takes the established-flow branch and looks the flow up in
// routing_tuples_map instead of routing it.
static __always_inline int
set_ipv4_tcp_established(struct __sk_buff *skb,
			 __u32 saddr, __u32 daddr,
			 __u16 sport, __u16 dport)
{
	int ret = set_ipv4_tcp(skb, saddr, daddr, sport, dport);
	if (ret)
		return ret;

	void *data = (void *)(long)skb->data;
	void *data_end = (void *)(long)skb->data_end;
	struct tcphdr *tcp = data + ETH_HLEN + IP4_HLEN;
	if ((void *)(tcp + 1) > data_end) {
		bpf_printk("data + sizeof(*tcp) > data_end\n");
		return TC_ACT_SHOT;
	}
	tcp->syn = 0;
	tcp->ack = 1;
	return TC_ACT_OK;
}

// set_ipv4_tcp_synack generates an IPv4 TCP SYN-ACK packet.
static __always_inline int
set_ipv4_tcp_synack(struct __sk_buff *skb,
		    __u32 saddr, __u32 daddr,
		    __u16 sport, __u16 dport)
{
	int ret = set_ipv4_tcp(skb, saddr, daddr, sport, dport);
	if (ret)
		return ret;

	void *data = (void *)(long)skb->data;
	void *data_end = (void *)(long)skb->data_end;
	struct tcphdr *tcp = data + ETH_HLEN + IP4_HLEN;
	if ((void *)(tcp + 1) > data_end) {
		bpf_printk("data + sizeof(*tcp) > data_end\n");
		return TC_ACT_SHOT;
	}
	tcp->syn = 1;
	tcp->ack = 1;
	return TC_ACT_OK;
}

// set_crash_state marks the control plane gone (or back) and selects the
// unexpected-exit behavior the data path should apply.
static __always_inline void
set_crash_state(bool exited, __u8 behavior)
{
	__u8 one = 1;
	__u8 zero = 0;
	bpf_map_update_elem(&exited_map, &zero_key, exited ? &one : &zero, BPF_ANY);
	bpf_map_update_elem(&crash_behavior_map, &zero_key, &behavior, BPF_ANY);
}

static __always_inline int
check_routing_ipv4_tcp(struct __sk_buff *skb,
		    __u32 expected_status_code,
		    __u32 saddr, __u32 daddr,
		    __u16 sport, __u16 dport)
{
	__u32 *status_code;

	void *data = (void *)(long)skb->data;
	void *data_end = (void *)(long)skb->data_end;

	if (data + sizeof(*status_code) > data_end) {
		bpf_printk("data + sizeof(*status_code) > data_end\n");
		return TC_ACT_SHOT;
	}

	status_code = data;
	if (*status_code != expected_status_code) {
		bpf_printk("status_code(%d) != %d\n", *status_code, expected_status_code);
		return TC_ACT_SHOT;
	}

	if (expected_status_code == TC_ACT_REDIRECT) {
		if (skb->cb[0] != TPROXY_MARK) {
			bpf_printk("skb->cb[0] != TPROXY_MARK\n");
			return TC_ACT_SHOT;
		}

		if (skb->cb[1] != IPPROTO_TCP) {
			bpf_printk("skb->cb[1] != IPPROTO_TCP\n");
			return TC_ACT_SHOT;
		}

	}

	struct ethhdr *eth = data + sizeof(*status_code);
	if ((void *)(eth + 1) > data_end) {
		bpf_printk("data + sizeof(*eth) > data_end\n");
		return TC_ACT_SHOT;
	}
	if (eth->h_proto != bpf_htons(ETH_P_IP)) {
		bpf_printk("eth->h_proto != ETH_P_IP\n");
		return TC_ACT_SHOT;
	}

	struct iphdr *ip = (void *)eth + ETH_HLEN;
	if ((void *)(ip + 1) > data_end) {
		bpf_printk("data + sizeof(*ip) > data_end\n");
		return TC_ACT_SHOT;
	}
	if (ip->protocol != IPPROTO_TCP) {
		bpf_printk("ip->protocol != IPPROTO_TCP\n");
		return TC_ACT_SHOT;
	}
	if (ip->saddr != bpf_htonl(saddr)) {
		bpf_printk("ip->saddr != %pI4\n", &saddr);
		return TC_ACT_SHOT;
	}
	if (ip->daddr != bpf_htonl(daddr)) {
		bpf_printk("ip->daddr != %pI4\n", &daddr);
		return TC_ACT_SHOT;
	}

	struct tcphdr *tcp = (void *)ip + IP4_HLEN;
	if ((void *)(tcp + 1) > data_end) {
		bpf_printk("data + sizeof(*tcp) > data_end\n");
		return TC_ACT_SHOT;
	}
	if (tcp->source != bpf_htons(sport)) {
		bpf_printk("tcp->source != %d\n", sport);
		return TC_ACT_SHOT;
	}
	if (tcp->dest != bpf_htons(dport)) {
		bpf_printk("tcp->dest != %d\n", dport);
		return TC_ACT_SHOT;
	}

	if (expected_status_code == TC_ACT_REDIRECT) {
		struct tuples tuples = {};
		tuples.five.sip.u6_addr32[2] = bpf_htonl(0xffff);
		tuples.five.sip.u6_addr32[3] = ip->saddr;
		tuples.five.dip.u6_addr32[2] = bpf_htonl(0xffff);
		tuples.five.dip.u6_addr32[3] = ip->daddr;
		tuples.five.sport = tcp->source;
		tuples.five.dport = tcp->dest;
		tuples.five.l4proto = ip->protocol;

		struct routing_result *routing_result;
		routing_result = bpf_map_lookup_elem(&routing_tuples_map, &tuples.five);
		if (!routing_result) {
			bpf_printk("routing_result == NULL\n");
			return TC_ACT_SHOT;
		}

		if (routing_result->outbound != OUTBOUND_USER_DEFINED_MIN) {
			bpf_printk("routing_result->outbound != OUTBOUND_USER_DEFINED_MIN\n");
			return TC_ACT_SHOT;
		}
	}

	return TC_ACT_OK;
}

static __always_inline void
set_outbound_connectivity(__u8 outbound)
{
	__u32 val = OUTBOUND_CONNECTIVITY_CONTROL_PLANE;
	__u32 k1 = outbound_connectivity_key(outbound, IPPROTO_TCP, false);
	__u32 k2 = outbound_connectivity_key(outbound, IPPROTO_TCP, true);
	__u32 k3 = outbound_connectivity_key(outbound, IPPROTO_UDP, false);
	__u32 k4 = outbound_connectivity_key(outbound, IPPROTO_UDP, true);

	bpf_map_update_elem(&outbound_connectivity_map, &k1, &val, BPF_ANY);
	bpf_map_update_elem(&outbound_connectivity_map, &k2, &val, BPF_ANY);
	bpf_map_update_elem(&outbound_connectivity_map, &k3, &val, BPF_ANY);
	bpf_map_update_elem(&outbound_connectivity_map, &k4, &val, BPF_ANY);
}

static __always_inline void
set_routing_fallback(__u8 outbound, bool must, const void *key)
{
	struct match_set ms = {
		.type = MatchType_Fallback,
		.outbound = outbound,
		.must = must,
	};
	bpf_map_update_elem(&routing_map, key, &ms, BPF_ANY);
	set_outbound_connectivity(outbound);
}

// set_ipv4_udp_frag builds an Ethernet + IPv4 fragmented packet. When
// (frag_off_host & 0x1FFF) == 0 it emits a UDP header (first fragment);
// otherwise it emits 8 bytes of opaque payload (trailing fragment).
static __always_inline int
set_ipv4_udp_frag(struct __sk_buff *skb,
		  __u32 saddr, __u32 daddr,
		  __u16 sport, __u16 dport,
		  __u16 frag_id, __u16 frag_off_host)
{
	bool is_first = (frag_off_host & 0x1FFF) == 0;
	__u32 total_len = ETH_HLEN + IP4_HLEN + (is_first ? sizeof(struct udphdr) : 8);

	bpf_skb_change_tail(skb, total_len, 0);

	void *data = (void *)(long)skb->data;
	void *data_end = (void *)(long)skb->data_end;

	struct ethhdr *eth = data;
	if ((void *)(eth + 1) > data_end)
		return TC_ACT_SHOT;
	eth->h_dest[0] = 0x0;
	eth->h_dest[1] = 0x1;
	eth->h_dest[2] = 0x2;
	eth->h_dest[3] = 0x3;
	eth->h_dest[4] = 0x4;
	eth->h_dest[5] = 0x5;
	eth->h_source[0] = 0x6;
	eth->h_source[1] = 0x7;
	eth->h_source[2] = 0x8;
	eth->h_source[3] = 0x9;
	eth->h_source[4] = 0xa;
	eth->h_source[5] = 0xb;
	eth->h_proto = bpf_htons(ETH_P_IP);

	struct iphdr *ip = data + ETH_HLEN;
	if ((void *)(ip + 1) > data_end)
		return TC_ACT_SHOT;
	ip->ihl = 5;
	ip->version = 4;
	ip->tos = 4 << 2;
	ip->tot_len = bpf_htons(total_len - ETH_HLEN);
	ip->id = bpf_htons(frag_id);
	ip->frag_off = bpf_htons(frag_off_host);
	ip->check = 0;
	ip->protocol = IPPROTO_UDP;
	ip->saddr = bpf_htonl(saddr);
	ip->daddr = bpf_htonl(daddr);

	if (is_first) {
		struct udphdr *udp = data + ETH_HLEN + IP4_HLEN;
		if ((void *)(udp + 1) > data_end)
			return TC_ACT_SHOT;
		udp->source = bpf_htons(sport);
		udp->dest = bpf_htons(dport);
		udp->len = bpf_htons(sizeof(*udp));
		udp->check = 0;
	}
	return TC_ACT_OK;
}

// set_ipv6_udp_frag builds an Ethernet + IPv6 + Fragment header packet.
// When (frag_off_host & 0xFFF8) == 0 it emits a UDP header (first fragment);
// otherwise it emits 8 bytes of opaque payload (trailing fragment).
static __always_inline int
set_ipv6_udp_frag(struct __sk_buff *skb,
		  const __be32 saddr_be32[4], const __be32 daddr_be32[4],
		  __u16 sport, __u16 dport,
		  __u32 frag_id, __u16 frag_off_host, __u8 frag_nexthdr)
{
	bool is_first = (frag_off_host & 0xFFF8) == 0;
	__u32 payload_len = sizeof(struct frag_hdr) +
			    (is_first ? sizeof(struct udphdr) : 8);
	__u32 total_len = ETH_HLEN + IP6_HLEN + payload_len;

	bpf_skb_change_tail(skb, total_len, 0);

	void *data = (void *)(long)skb->data;
	void *data_end = (void *)(long)skb->data_end;

	struct ethhdr *eth = data;
	if ((void *)(eth + 1) > data_end)
		return TC_ACT_SHOT;
	eth->h_dest[0] = 0x0;
	eth->h_dest[1] = 0x1;
	eth->h_dest[2] = 0x2;
	eth->h_dest[3] = 0x3;
	eth->h_dest[4] = 0x4;
	eth->h_dest[5] = 0x5;
	eth->h_source[0] = 0x6;
	eth->h_source[1] = 0x7;
	eth->h_source[2] = 0x8;
	eth->h_source[3] = 0x9;
	eth->h_source[4] = 0xa;
	eth->h_source[5] = 0xb;
	eth->h_proto = bpf_htons(ETH_P_IPV6);

	struct ipv6hdr *ip6 = data + ETH_HLEN;
	if ((void *)(ip6 + 1) > data_end)
		return TC_ACT_SHOT;
	__builtin_memset(ip6, 0, sizeof(*ip6));
	ip6->version = 6;
	ip6->payload_len = bpf_htons(payload_len);
	ip6->nexthdr = IPPROTO_FRAGMENT;
	__builtin_memcpy(ip6->saddr.in6_u.u6_addr32, saddr_be32, 16);
	__builtin_memcpy(ip6->daddr.in6_u.u6_addr32, daddr_be32, 16);

	struct frag_hdr *fragh = (void *)ip6 + IP6_HLEN;
	if ((void *)(fragh + 1) > data_end)
		return TC_ACT_SHOT;
	fragh->nexthdr = frag_nexthdr;
	fragh->reserved = 0;
	fragh->frag_off = bpf_htons(frag_off_host);
	fragh->identification = bpf_htonl(frag_id);

	if (is_first) {
		struct udphdr *udp = (void *)fragh + sizeof(*fragh);
		if ((void *)(udp + 1) > data_end)
			return TC_ACT_SHOT;
		udp->source = bpf_htons(sport);
		udp->dest = bpf_htons(dport);
		udp->len = bpf_htons(sizeof(*udp));
		udp->check = 0;
	}
	return TC_ACT_OK;
}

// set_ipv4_udp_payload8 builds an IPv4 UDP packet carrying an 8-byte payload
// whose first byte is first_byte (remaining 7 bytes zeroed).
static __always_inline int
set_ipv4_udp_payload8(struct __sk_buff *skb,
		      __u32 saddr, __u32 daddr,
		      __u16 sport, __u16 dport,
		      __u8 first_byte)
{
	__u32 udp_off = ETH_HLEN + IP4_HLEN;
	__u32 payload_off = udp_off + sizeof(struct udphdr);
	__u32 total_len = payload_off + 8;

	bpf_skb_change_tail(skb, total_len, 0);

	void *data = (void *)(long)skb->data;
	void *data_end = (void *)(long)skb->data_end;

	struct ethhdr *eth = data;
	if ((void *)(eth + 1) > data_end)
		return TC_ACT_SHOT;
	eth->h_dest[0] = 0x0;
	eth->h_dest[1] = 0x1;
	eth->h_dest[2] = 0x2;
	eth->h_dest[3] = 0x3;
	eth->h_dest[4] = 0x4;
	eth->h_dest[5] = 0x5;
	eth->h_source[0] = 0x6;
	eth->h_source[1] = 0x7;
	eth->h_source[2] = 0x8;
	eth->h_source[3] = 0x9;
	eth->h_source[4] = 0xa;
	eth->h_source[5] = 0xb;
	eth->h_proto = bpf_htons(ETH_P_IP);

	struct iphdr *ip = data + ETH_HLEN;
	if ((void *)(ip + 1) > data_end)
		return TC_ACT_SHOT;
	ip->ihl = 5;
	ip->version = 4;
	ip->tos = 4 << 2;
	ip->tot_len = bpf_htons(total_len - ETH_HLEN);
	ip->id = 0;
	ip->frag_off = 0;
	ip->check = 0;
	ip->protocol = IPPROTO_UDP;
	ip->saddr = bpf_htonl(saddr);
	ip->daddr = bpf_htonl(daddr);

	struct udphdr *udp = data + udp_off;
	if ((void *)(udp + 1) > data_end)
		return TC_ACT_SHOT;
	udp->source = bpf_htons(sport);
	udp->dest = bpf_htons(dport);
	udp->len = bpf_htons(sizeof(*udp) + 8);
	udp->check = 0;

	__u8 *payload = data + payload_off;
	if ((void *)(payload + 8) > data_end)
		return TC_ACT_SHOT;
	__builtin_memset(payload, 0, 8);
	payload[0] = first_byte;

	return TC_ACT_OK;
}