// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>

// +build ignore

// Disable implicit CO-RE from vmlinux.h to bypass bad relocation caused by GCC 15 DTE stripping UAPI structs.
#define BPF_NO_PRESERVE_ACCESS_INDEX 1

#include "headers/errno-base.h"
#include "headers/if_ether_defs.h"
#include "headers/pkt_cls_defs.h"
#include "headers/socket_defs.h"
#include "headers/upai_in6_defs.h"
#include "headers/vmlinux.h"

#include "headers/bpf_core_read.h"
#include "headers/bpf_endian.h"
#include "headers/bpf_helpers.h"
// #define __DEBUG_ROUTING
// #define __PRINT_ROUTING_RESULT
// #define __PRINT_SETUP_PROCESS_CONNNECTION
// #define __DEBUG
// #define __UNROLL_ROUTE_LOOP

#ifndef __DEBUG
#undef bpf_printk
#define bpf_printk(...) ((void)0)
#endif
// #define likely(x) x
// #define unlikely(x) x
#define likely(x) __builtin_expect((x), 1)
#define unlikely(x) __builtin_expect((x), 0)
#ifndef BIT
#define BIT(nr) (1UL << (nr))
#endif

#define IPV6_BYTE_LENGTH 16
#define TASK_COMM_LEN 16

#define PACKET_HOST 0
#define PACKET_OTHERHOST 3

#define NOWHERE_IFINDEX 0

#ifndef MAX_MATCH_SET_LEN
#define MAX_MATCH_SET_LEN \
	(32 * 32) // Should be sync with common/consts/ebpf.go.
#endif
_Static_assert((MAX_MATCH_SET_LEN) >= 32 &&
	       ((MAX_MATCH_SET_LEN) % 32) == 0 &&
	       ((((MAX_MATCH_SET_LEN) / 32) &
		 (((MAX_MATCH_SET_LEN) / 32) - 1)) == 0),
	       "MAX_MATCH_SET_LEN/32 must be a non-zero power of two for bitmap mask");
#define ROUTING_EPOCH_SLOTS 2U
#define MAX_LPM_SIZE 2048000
#define MAX_LPM_SLOT_LEN MAX_MATCH_SET_LEN
#define MAX_LPM_NUM (ROUTING_EPOCH_SLOTS * MAX_LPM_SLOT_LEN + 8)
// Overridable so a test build can shrink the map and exercise the
// write-failure/event/janitor path without patching the source.
#ifndef MAX_DST_MAPPING_NUM
#define MAX_DST_MAPPING_NUM 65536
#endif
#define MAX_DOMAIN_ROUTING_NUM 65536
#define MAX_ARG_LEN 128

#define UTP_MAX_EXTENSIONS 4
#define IPV6_MAX_EXTENSIONS 8

#define ipv6_optlen(p) (((p)+1) << 3)

#define OUTBOUND_DIRECT 0
#define OUTBOUND_BLOCK 1
#define OUTBOUND_MUST_RULES 0xFC
#define OUTBOUND_CONTROL_PLANE_ROUTING 0xFD
#define OUTBOUND_LOGICAL_OR 0xFE
#define OUTBOUND_LOGICAL_AND 0xFF
#define OUTBOUND_LOGICAL_MASK 0xFE

#define TPROXY_MARK 0x8000000

#define NDP_REDIRECT 137

#define PARSE_FRAGMENT 2

// Param keys:
static const __u32 zero_key;

// Outbound Connectivity Map (array indexed by (outbound<<2)|(is_udp<<1)|is_ipv6):
// Values are stored offset by +1 so kernel zero-initialization (0) preserves the
// historical missing-key fallback (1 = direct):
//   0 = unset (fallback to direct -> check_connectivity_map returns 1)
//   1 = go control plane (-> returns 0)
//   2 = direct (-> returns 1)
//   3 = block (-> returns 2)
#define OUTBOUND_CONNECTIVITY_UNSET         0
#define OUTBOUND_CONNECTIVITY_CONTROL_PLANE 1
#define OUTBOUND_CONNECTIVITY_DIRECT        2
#define OUTBOUND_CONNECTIVITY_BLOCK         3

static __always_inline __u32
outbound_connectivity_key(__u8 outbound, __u8 l4proto, bool is_ipv6)
{
	return ((__u32)outbound << 2) |
	       ((l4proto == IPPROTO_UDP ? 1U : 0U) << 1) |
	       (is_ipv6 ? 1U : 0U);
}

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__type(key, __u32);
	__type(value, __u32);
	__uint(max_entries, 256 * 2 * 2); // outbound * l4proto * ipversion
} outbound_connectivity_map SEC(".maps");

// Sockmap:
// Slots for the tproxy listener pool (see tproxy_reuseport). Keys are
// interleaved: 2*i is the i-th TCP listener and 2*i+1 the i-th UDP listener,
// so the default single-listener layout (key 0 = TCP, key 1 = UDP) is
// preserved.
#define TPROXY_REUSEPORT_MAX 16
struct {
	__uint(type, BPF_MAP_TYPE_SOCKMAP);
	__type(key, __u32);
	__type(value, __u64); // fd of socket.
	__uint(max_entries, 2 * TPROXY_REUSEPORT_MAX);
} listen_socket_map SEC(".maps");

union ip6 {
	__u8 u6_addr8[16];
	__be16 u6_addr16[8];
	__be32 u6_addr32[4];
	__be64 u6_addr64[2];
};

struct redirect_tuple {
	union ip6 sip;
	union ip6 dip;
};

struct redirect_entry {
	__u32 ifindex;
	__u8 smac[6];
	__u8 dmac[6];
	__u8 from_wan;
	__u8 padding[3];
	__u64 last_seen_ns;
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, struct redirect_tuple);
	__type(value, struct redirect_entry);
	__uint(max_entries, 65536);
} redirect_track SEC(".maps");
// BPF_F_NO_PREALLOC allocates entries on demand, but the kernel still
// charges the bucket array at load time: max_entries * 16 B, i.e. 1 MiB
// at the 65536 slots below, whatever the live entry count is (measured on
// kernel 6.17). The same floor applies to routing_tuples_map,
// domain_routing_map and domain_bump_map, so size each one
// to its measured live count with wide headroom and treat the janitor's
// capacity warning as the signal to raise it again.


struct routing_result {
	__u32 mark;
	__u8 must;
	__u8 mac[6];
	__u8 outbound;
	__u8 pname[TASK_COMM_LEN];
	__u32 pid;
	__u32 ifindex;
	__u8 dscp;
	__u8 state;
	__u32 syn_seq;
	__u64 last_seen_ns;
};

struct tuples_key {
	union ip6 sip;
	union ip6 dip;
	__u16 sport;
	__u16 dport;
	__u8 l4proto;
	__u8 pad[3];
};

_Static_assert(__builtin_offsetof(struct tuples_key, sip) ==
		       __builtin_offsetof(struct redirect_tuple, sip) &&
		       __builtin_offsetof(struct tuples_key, dip) ==
			       __builtin_offsetof(struct redirect_tuple, dip) &&
		       sizeof(struct redirect_tuple) == 32,
	       "redirect_tuple must be an exact 32-byte prefix of tuples_key");

struct tuples {
	struct tuples_key five;
	__u8 dscp;
};
struct dae_param {
	__u32 control_plane_pid;
	__u32 dae0_ifindex;
	__u8 dae0peer_mac[6];
	__u8 padding_after_mac[2]; // pad to align use_redirect_peer
	__u8 use_redirect_peer;
	__u8 has_bpf_get_current_task;
	// Number of tproxy listener sockets per l4proto in listen_socket_map
	// (tproxy_reuseport). 0 is treated as 1.
	__u8 tproxy_reuseport;
	__u8 padding2;
	// dae_socket_mark is set on dae's own sockets to identify them.
	__u32 dae_socket_mark;
	// Network namespace cookie of daens (SO_NETNS_COOKIE); 0 disables the
	// root-cgroup sock_ops TCP binding hook.
	__u64 daens_netns_cookie;
};

const volatile struct dae_param PARAM = {};

/* dae_ifindex_map holds the runtime-updatable ifindex of the dae0 device.
 * Unlike PARAM.dae0_ifindex (frozen in .rodata at load time), this ARRAY map
 * can be updated from userspace without reloading the BPF program. This allows
 * hot-recovery when the kernel recreates the netkit/veth device and assigns a
 * new ifindex. BPF falls back to PARAM.dae0_ifindex if the map is uninitialized.
 */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__type(key, __u32);
	__type(value, __u32);
	__uint(max_entries, 1);
} dae_ifindex_map SEC(".maps");

// routing_tuples_map uses HASH (not LRU) so the kernel never silently evicts
// entries. Active connections refresh last_seen_ns on every packet; stale
// entries are cleaned by the Go-side janitor with dual timeout (e.g. 30m for
// ACTIVE/UDP & 10s for CLOSING).
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, struct tuples_key);
	__type(value, struct routing_result);
	__uint(max_entries, MAX_DST_MAPPING_NUM);
	__uint(pinning, LIBBPF_PIN_NONE);
} routing_tuples_map SEC(".maps");
// BPF_F_NO_PREALLOC allocates entries on demand, but the kernel still
// charges the bucket array at load time: max_entries * 16 B, i.e. 1 MiB
// at the 65536 slots below, whatever the live entry count is (measured on
// kernel 6.17). The same floor applies to routing_tuples_map,
// domain_routing_map and domain_bump_map, so size each one
// to its measured live count with wide headroom and treat the janitor's
// capacity warning as the signal to raise it again.

// ---------------------------------------------------------------------------
// Datapath events: eBPF -> control plane proactive notification.
//
// A bounded datapath structure that rejects a write is a condition the control
// plane must know about immediately (and, for the maps it can, relieve). The
// ring buffer carries that notification; the control plane consumes it and
// decides whether to sweep, throttle or just report.
//
// Two rules keep this safe under a flood:
//   1. the per-slot exact counter is incremented before any throttling, so the
//      reported volume is never understated by a lost event;
//   2. the event itself is throttled to one per (type, site) per second,
//      because the ring buffer is a bounded shared resource and a flood must
//      not be able to starve the other event types out of it.
// ---------------------------------------------------------------------------

// Event types. Append-only: the Go decoder (control/datapath_events.go) maps
// these numbers to names.
enum dae_event_type {
	DAE_EVENT_UNSPECIFIED = 0,
	DAE_EVENT_ROUTING_TUPLES_WRITE_FAILED = 1,
	DAE_EVENT_REDIRECT_TRACK_WRITE_FAILED = 2,
	DAE_EVENT_SK_PID_WRITE_FAILED = 3,
	DAE_EVENT_TCP_BINDING_WRITE_FAILED = 4,
};

#define EVENT_SLOT_TYPES 8
#define EVENT_SLOT_SITES 8
#define EVENT_SLOT_COUNT (EVENT_SLOT_TYPES * EVENT_SLOT_SITES)
#define EVENT_SLOT_KEY(type, site) \
	(((type) % EVENT_SLOT_TYPES) * EVENT_SLOT_SITES + ((site) % EVENT_SLOT_SITES))
#define EVENT_EMIT_INTERVAL_NS 1000000000ULL /* 1s per (type, site) */

struct dae_event {
	__u64 timestamp_ns;
	__u32 type;
	__u32 site;
	__s32 err;
	__u32 l4proto;
};

struct dae_event_slot {
	__u64 count;      /* exact failure count, never throttled */
	__u64 last_emit_ns;
	__s32 last_err;
	__u32 last_l4proto;
};

/* The Go decoder reads these fields by offset; any change here must be mirrored
 * in control/datapath_events.go (and its layout test). */
typedef char dae_event_layout_check[(sizeof(struct dae_event) == 24) ? 1 : -1];
typedef char dae_event_slot_layout_check[(sizeof(struct dae_event_slot) == 24) ? 1 : -1];

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 14); /* 16 KiB of throttled 24-byte diagnostics */
} event_ringbuf SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__type(key, __u32);
	__type(value, struct dae_event_slot);
	__uint(max_entries, EVENT_SLOT_COUNT);
} event_slots SEC(".maps");

static __always_inline void note_dae_event(__u32 type, __u32 site, __s32 err,
					   __u32 l4proto)
{
	__u32 key = EVENT_SLOT_KEY(type, site);
	struct dae_event_slot *slot = bpf_map_lookup_elem(&event_slots, &key);
	struct dae_event *ev;
	__u64 now;

	if (!slot)
		return;

	__sync_fetch_and_add(&slot->count, 1);
	slot->last_err = err;
	slot->last_l4proto = l4proto;

	now = bpf_ktime_get_ns();
	if (now - slot->last_emit_ns < EVENT_EMIT_INTERVAL_NS)
		return;
	slot->last_emit_ns = now;

	ev = bpf_ringbuf_reserve(&event_ringbuf, sizeof(*ev), 0);
	if (!ev)
		return; /* ring buffer full: lose the notification, keep the count */
	ev->timestamp_ns = now;
	ev->type = type;
	ev->site = site;
	ev->err = err;
	ev->l4proto = l4proto;
	bpf_ringbuf_submit(ev, 0);
#ifdef __DEBUG_ROUTING
	bpf_printk("dae event: type=%d site=%d err=%d", (int)type, (int)site,
		   (int)err);
#endif
}

// Array of LPM tries:
struct lpm_key {
	struct bpf_lpm_trie_key trie_key;
	__be32 data[4];
};

struct map_lpm_type {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(max_entries, MAX_LPM_SIZE);
	__uint(key_size, sizeof(struct lpm_key));
	__uint(value_size, sizeof(__u32));
} unused_lpm_type SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY_OF_MAPS);
	__uint(key_size, sizeof(__u32));
	__uint(max_entries, MAX_LPM_NUM);
	// __uint(pinning, LIBBPF_PIN_BY_NAME);
	__array(values, struct map_lpm_type);
} lpm_array_map SEC(".maps");

// Private 1-slot map-in-map used by userspace as a synchronous RCU grace
// barrier: updating slot 0 (even with the same inner map FD) invokes the
// kernel's maybe_wait_bpf_programs() / synchronize_rcu(), draining all
// in-flight BPF program invocations that observed pre-update map state.
struct map_grace_inner {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u32);
} retire_grace_inner SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY_OF_MAPS);
	__uint(key_size, sizeof(__u32));
	__uint(max_entries, 1);
	__array(values, struct map_grace_inner);
} retire_grace_root SEC(".maps");

enum __attribute__((packed)) MatchType {
	/// WARNING: MUST SYNC WITH common/consts/ebpf.go.
	MatchType_DomainSet,
	MatchType_IpSet,
	MatchType_SourceIpSet,
	MatchType_Port,
	MatchType_SourcePort,
	MatchType_L4Proto,
	MatchType_IpVersion,
	MatchType_Mac,
	MatchType_ProcessName,
	MatchType_IfIndex,
	MatchType_Dscp,
	MatchType_Fallback,
};

enum __attribute__((packed)) L4ProtoType {
	L4ProtoType_TCP = 1,
	L4ProtoType_UDP = 2,
	L4ProtoType_uTP = 4,
};

enum __attribute__((packed)) IpVersionType {
	IpVersionType_4 = 1,
	IpVersionType_6,
};

struct port_range {
	__u16 port_start;
	__u16 port_end;
};

/*
 * Rule is like as following:
 *
 * domain(geosite:cn, suffix: google.com) && l4proto(tcp) -> my_group
 *
 * pseudocode: domain(geosite:cn || suffix:google.com) && l4proto(tcp) ->
 * my_group
 *
 * A match_set can be: IP set geosite:cn, suffix google.com, tcp proto
 */
struct match_set {
	union {
		__u8 __value[16]; // Placeholder for bpf2go.

		__u32 index;
		struct port_range port_range;
		enum L4ProtoType l4proto_type;
		enum IpVersionType ip_version;
		__u32 pname[TASK_COMM_LEN / 4];
		__u32 ifindex;
		__u8 dscp;
	};
	bool not ; // A subrule flag (this is not a match_set flag).
	enum MatchType type;
	__u8 outbound; // User-defined value range is [0, 252].
	bool must;
	__u32 mark;
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__type(key, __u32);
	__type(value, struct match_set);
	__uint(max_entries, ROUTING_EPOCH_SLOTS * MAX_MATCH_SET_LEN);
	// __uint(pinning, LIBBPF_PIN_BY_NAME);
} routing_map SEC(".maps");

// key=epoch slot (0 or 1): active routing rules length for that slot.
// Populated by Go before flipping active_routing_epoch_map[0], read by
// route() to bound bpf_loop.
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__type(key, __u32);
	__type(value, __u32);
	__uint(max_entries, ROUTING_EPOCH_SLOTS);
} routing_meta_map SEC(".maps");

// key=0: active routing epoch slot (0 or 1).
// Userspace populates the inactive slot (active ^ 1) in lpm_array_map,
// routing_map, and routing_meta_map before flipping this entry atomically.
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__type(key, __u32);
	__type(value, __u32);
	__uint(max_entries, 1);
} active_routing_epoch_map SEC(".maps");

struct domain_routing {
	__u32 bitmap[MAX_MATCH_SET_LEN / 32];
};

// domain_routing_map / domain_bump_map are fully managed by user space
// (control plane). Use BPF_MAP_TYPE_HASH (not LRU) so the kernel never
// silently evicts entries; entries are only inserted/removed when user
// space adds/removes a DNS lookup cache entry, keeping the two states
// in sync.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, __be32[4]);
	__type(value, struct domain_routing);
	__uint(max_entries, MAX_DOMAIN_ROUTING_NUM);
	/// NOTICE: No persistence.
	// __uint(pinning, LIBBPF_PIN_BY_NAME);
} domain_routing_map SEC(".maps");
// BPF_F_NO_PREALLOC allocates entries on demand, but the kernel still
// charges the bucket array at load time: max_entries * 16 B, i.e. 1 MiB
// at the 65536 slots below, whatever the live entry count is (measured on
// kernel 6.17). The same floor applies to routing_tuples_map,
// domain_routing_map and domain_bump_map, so size each one
// to its measured live count with wide headroom and treat the janitor's
// capacity warning as the signal to raise it again.

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, __be32[4]);
	__type(value, struct domain_routing);
	__uint(max_entries, MAX_DOMAIN_ROUTING_NUM);
	/// NOTICE: No persistence.
	// __uint(pinning, LIBBPF_PIN_BY_NAME);
} domain_bump_map SEC(".maps");
// BPF_F_NO_PREALLOC allocates entries on demand, but the kernel still
// charges the bucket array at load time: max_entries * 16 B, i.e. 1 MiB
// at the 65536 slots below, whatever the live entry count is (measured on
// kernel 6.17). The same floor applies to routing_tuples_map,
// domain_routing_map and domain_bump_map, so size each one
// to its measured live count with wide headroom and treat the janitor's
// capacity warning as the signal to raise it again.


struct pid_pname {
	__u32 pid;
	char pname[TASK_COMM_LEN];
};

// Non-cloned per-socket process identity. Reclaimed automatically by the
// kernel when the socket is destroyed (no capacity ceiling, no sock_release
// hook, no userspace janitor sweep).
struct {
	__uint(type, BPF_MAP_TYPE_SK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, struct pid_pname);
} sk_pid_map SEC(".maps");

#define TCP_BINDING_CHILD 1

// Immutable routing decision bound directly to an accepted passive TPROXY TCP
// socket in daens. Eliminates 5-tuple aliasing races between accept() and
// routing_tuples_map lookups on rapid tuple reuse or retransmitted SYNs.
struct tcp_socket_binding {
	struct tuples_key tuples;
	struct routing_result result;
	__u32 kind;
	__u32 pad;
};

_Static_assert(sizeof(struct tcp_socket_binding) == 104,
	       "tcp_socket_binding size");

struct {
	__uint(type, BPF_MAP_TYPE_SK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, struct tcp_socket_binding);
} tcp_socket_binding_map SEC(".maps");

#ifdef __DAE_BPF_TEST
// Test-only fallback for unsocketed BPF_PROG_TEST_RUN TC skbs (skb->sk == NULL).
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct pid_pname);
} test_pid_pname_map SEC(".maps");
#endif

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u8);
} exited_map SEC(".maps");

// Unexpected-exit behavior of the data path, written by the control plane from
// global.unexpected_exit_behavior. It is a map rather than a PARAM constant
// because a reload must be able to change it without reloading the programs.
// MUST SYNC WITH common/consts/control.go (CrashBehavior).
enum crash_behavior {
    CRASH_BEHAVIOR_BYPASS = 0,          // legacy: let every packet through
    CRASH_BEHAVIOR_BLOCK = 1,           // drop everything but DNS
    CRASH_BEHAVIOR_RESPECT_ROUTING = 2, // keep kernel-direct flows, drop the rest
};

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u8);
} crash_behavior_map SEC(".maps");

#define MAX_FRAG_VERDICT_NUM 4096
#define FRAG_VERDICT_TTL_NS (30ULL * 1000000000ULL)

// Identity of one IP datagram under reassembly. Zero-initialize all bytes
// before populating fields for deterministic hashing. RFC 8200 reassembles
// IPv6 on (sip, dip, identification) alone; l4proto is populated only for
// IPv4 datagrams because a trailing IPv6 fragment stops at IPPROTO_FRAGMENT
// before any subsequent extension headers.
struct frag_key {
	union ip6 sip;
	union ip6 dip;
	__u32 frag_id;
	__u8 l4proto;
	__u8 pad[3];
};

_Static_assert(sizeof(struct frag_key) == 40, "frag_key size");

struct frag_verdict {
	__u32 verdict;
	__u32 pad;
	__u64 ktime_ns;
};

_Static_assert(sizeof(struct frag_verdict) == 16, "frag_verdict size");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__type(key, struct frag_key);
	__type(value, struct frag_verdict);
	__uint(max_entries, MAX_FRAG_VERDICT_NUM);
} frag_verdict_map SEC(".maps");

// Single per-CPU scratch map to stay under the 512-byte BPF stack limit while
// parsing directly in-place without a second map lookup or inter-struct copies.
// Note: tuples.five sits outside any union so its trailing padding bytes stay
// zeroed from map creation for routing_tuples_map hash-key stability.
struct parsed_packet {
	struct ethhdr ethh;
	struct tuples tuples;
	union {
		struct iphdr iph;
		struct ipv6hdr ipv6h;
	};
	struct tcphdr tcph;
	__u32 l4_payload_offset;
	__u32 frag_id;
	__u8 is_fragmented;
};

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__type(key, __u32);
	__type(value, struct parsed_packet);
	__uint(max_entries, 1);
} pkt_scratch_map SEC(".maps");

enum route_state_flags {
	ROUTE_STATE_BAD_RULE              = BIT(0),
	ROUTE_STATE_GOOD_SUBRULE          = BIT(1),
	ROUTE_STATE_MUST                  = BIT(2),
	ROUTE_STATE_DNS_QUERY             = BIT(3),
	ROUTE_STATE_DOMAIN_BUMP           = BIT(4), // dae_ppdn: domain_bump_map hit → need control plane
	ROUTE_STATE_SUBRULE_BUMP          = BIT(5), // dae_ppdn: current subrule hit domain_bump_map (ambiguous)
	ROUTE_STATE_DOMAIN_ROUTING_ABSENT = BIT(6), // negative lookup cache: dst IP absent from domain_routing_map
	ROUTE_STATE_DOMAIN_BUMP_ABSENT    = BIT(7), // negative lookup cache: dst IP absent from domain_bump_map
};

// Bit flags passed in route_flag[8] (route() options).
// Keep ROUTE_FLAG_IS_WAN == 1 for compatibility with callers passing 0/1.
#define ROUTE_FLAG_IS_WAN           BIT(0)
#define ROUTE_FLAG_SKIP_DOMAIN_BUMP BIT(1)

struct route_ctx {
	__u32 flag[8];
	__u32 routing_slot;
	__u8 is_wan;
	__u8 route_state;
	__u16 h_dport;
	__u16 h_sport;
	bool domain_routing_cached;
	bool domain_bump_cached;
	__s64 result;
	struct lpm_key lpm_key_saddr, lpm_key_daddr, lpm_key_mac;
	struct domain_routing domain_routing_cache;
	struct domain_routing domain_bump_cache;
};

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__type(key, __u32);
	__type(value, struct route_ctx);
	__uint(max_entries, 1);
} route_ctx_scratch_map SEC(".maps");

// Connection state constants for routing results.
enum routing_result_state {
	STATE_ACTIVE = 0,
	STATE_CLOSING = 1,  // Go-side closeRoutingTuplesEntry sets this for both TCP and UDP
};

// Functions:

// Throttle shared map last_seen_ns writes to 1s intervals to eliminate
// cross-CPU cache-line bouncing on high-PPS established flows.
#define LAST_SEEN_UPDATE_INTERVAL_NS 1000000000ULL

static __always_inline void touch_last_seen_at(__u64 *last_seen_ns, __u64 now)
{
	if (now - *last_seen_ns >= LAST_SEEN_UPDATE_INTERVAL_NS)
		*last_seen_ns = now;
}

static __always_inline void touch_last_seen(__u64 *last_seen_ns)
{
	touch_last_seen_at(last_seen_ns, bpf_ktime_get_ns());
}

static __always_inline __u64 get_now_ns(__u64 *cached_ns)
{
	if (!*cached_ns)
		*cached_ns = bpf_ktime_get_ns();
	return *cached_ns;
}

static __always_inline __u8 ipv4_get_dscp(const struct iphdr *iph)
{
	return (iph->tos & 0xfc) >> 2;
}

static __always_inline __u8 ipv6_get_dscp(const struct ipv6hdr *ipv6h)
{
	const __u8 *version_and_tc = (const __u8 *)ipv6h;

	/* Read DSCP from raw bytes to avoid bitfield layout variability. */
	return ((version_and_tc[0] & 0x0f) << 2) | (version_and_tc[1] >> 6);
}

static __always_inline __u8 ipv6_get_dscp_word0(__u32 word0)
{
	__u8 version_and_tc[4];

	__builtin_memcpy(version_and_tc, &word0, sizeof(version_and_tc));
	return ((version_and_tc[0] & 0x0f) << 2) | (version_and_tc[1] >> 6);
}

#define TCP_FLAG_FIN 0x01
#define TCP_FLAG_SYN 0x02
#define TCP_FLAG_RST 0x04
#define TCP_FLAG_ACK 0x10

/* Read the TCP flags byte (RFC 793 offset 13) directly so bpfeb and bpfel
 * decode identical bits without relying on host-endian bitfield layout. */
static __always_inline __u8 tcphdr_flags(const struct tcphdr *tcph)
{
	return ((const __u8 *)tcph)[13];
}

static __always_inline bool equal16(const __be32 x[4], const __be32 y[4])
{
	return ((__be64 *)x)[0] == ((__be64 *)y)[0] &&
	       ((__be64 *)x)[1] == ((__be64 *)y)[1];
}

static __always_inline bool is_extension_header(__u8 nexthdr)
{
	switch (nexthdr) {
	case IPPROTO_HOPOPTS:
	case IPPROTO_ROUTING:
	case IPPROTO_FRAGMENT:
	case IPPROTO_DSTOPTS:
	case IPPROTO_AH:
	case IPPROTO_MH:
		return true;
	default:
		return false;
	}
}

/* Total length in bytes of a walkable IPv6 extension header. AH (RFC 4302)
 * encodes its length in 4-octet units excluding the first 8 octets:
 * (payload_len + 2) * 4. Every other extension header (incl. MH) uses
 * 8-octet units, which is what ipv6_optlen computes.
 */
static __always_inline __u32 ipv6_exthdr_len(__u8 nexthdr, __u8 len_field)
{
	if (nexthdr == IPPROTO_AH)
		return (__u32)(len_field + 2) * 4;
	return ipv6_optlen(len_field);
}

// Without an L2 header the verifier places the IP header at NET_IP_ALIGN (2),
// so a field at a multiple of 4 sits at 2 mod 4 and strict-alignment kernels
// reject a 4-byte load of it. On that path pkt_load32 reads such a field as two
// 2-byte halves, and pkt_load16 reads 2-byte fields as volatile so clang cannot
// fuse neighbouring halves into one such 4-byte load.
// Port of daeuniverse/dae PR #1160 (issue #1159: LoongArch ARCH_STRICT_ALIGN).
static __always_inline __u16 pkt_load16(const void *p)
{
	return *(const volatile __u16 *)p;
}

static __always_inline __u32 pkt_load32(const void *p, __u32 link_h_len)
{
	// With an Ethernet header (link_h_len == ETH_HLEN == 14), NET_IP_ALIGN (2)
	// + 14 = 16, so IPv4/IPv6/L4 32-bit fields are 4-byte aligned and can use a
	// single direct 32-bit load. Only L3-only hooks (link_h_len == 0) sit at
	// 2 mod 4 and need the volatile 16-bit split for ARCH_STRICT_ALIGN kernels.
	if (link_h_len != 0)
		return *(const __u32 *)p;

	union {
		__u16 half[2];
		__u32 word;
	} v;

	v.half[0] = pkt_load16(p);
	v.half[1] = pkt_load16((const __u16 *)p + 1);
	return v.word;
}

// struct iphdr declares ihl as a bitfield whose layout follows the target's
// endianness rather than the wire format: on a big-endian build `iph->ihl`
// reads the version nibble. Read the first header byte directly so IPv4
// header validation and L4 offsets are identical on little- and big-endian
// builds.
static __always_inline __u8 iphdr_ihl(const void *p)
{
	return ((const __u8 *)p)[0] & 0x0f;
}

static __always_inline int
parse_l4_fast(void *data, void *data_end, __u32 l4_offset, __u32 link_h_len,
	      __u8 l4proto, struct parsed_packet *pkt)
{
	struct tuples *tuples = &pkt->tuples;
	struct tcphdr *tcph = &pkt->tcph;

	switch (l4proto) {
	case IPPROTO_TCP: {
		struct tcphdr *tcph_ptr = data + l4_offset;

		if ((void *)(tcph_ptr + 1) > data_end)
			return -1;
		tuples->five.sport = pkt_load16(&tcph_ptr->source);
		tuples->five.dport = pkt_load16(&tcph_ptr->dest);
		tcph->seq = pkt_load32(&tcph_ptr->seq, link_h_len);
		// Single-byte copy of TCP flags (fin/syn/rst/psh/ack/urg/ece/cwr)
		// instead of four separate bitfield read-modify-writes.
		((__u8 *)tcph)[13] = ((const __u8 *)tcph_ptr)[13];
		return 0;
	}
	case IPPROTO_UDP: {
		struct udphdr *udph_ptr = data + l4_offset;

		if ((void *)(udph_ptr + 1) > data_end)
			return -1;
		tuples->five.sport = pkt_load16(&udph_ptr->source);
		tuples->five.dport = pkt_load16(&udph_ptr->dest);
		pkt->l4_payload_offset = l4_offset + sizeof(struct udphdr);
		return 0;
	}
	default:
		return 1;
	}
}

static __always_inline int
parse_l4_slow(struct __sk_buff *skb, __u32 offset, __u8 l4proto,
	      struct parsed_packet *pkt)
{
	struct tuples *tuples = &pkt->tuples;
	struct tcphdr *tcph = &pkt->tcph;
	int ret;

	switch (l4proto) {
	case IPPROTO_TCP:
		ret = bpf_skb_load_bytes(skb, offset, tcph, sizeof(*tcph));
		if (ret)
			return -EFAULT;
		tuples->five.sport = tcph->source;
		tuples->five.dport = tcph->dest;
		return 0;
	case IPPROTO_UDP: {
		struct udphdr udph;

		ret = bpf_skb_load_bytes(skb, offset, &udph, sizeof(udph));
		if (ret)
			return -EFAULT;
		tuples->five.sport = udph.source;
		tuples->five.dport = udph.dest;
		pkt->l4_payload_offset = offset + sizeof(udph);
		return 0;
	}
	default:
		return 1;
	}
}

// Fast-path packet parsing via bpf_skb_pull_data + direct access.
// Populates pkt->ethh, pkt->tuples, the active L4 header, and metadata in place.
// Returns 0 on success, -1 for slow-path fallback, -EFAULT for malformed,
// PARSE_FRAGMENT for non-initial fragments.
static __always_inline int
parse_transport_fast(struct __sk_buff *skb, __u32 link_h_len,
		     struct parsed_packet *pkt)
{
	struct ethhdr *ethh = &pkt->ethh;
	struct tuples *tuples = &pkt->tuples;

	void *data, *data_end;
	__u32 offset = 0;

	pkt->l4_payload_offset = 0;
	pkt->frag_id = 0;
	pkt->is_fragmented = 0;

	// Only pull header bytes when the linear head is actually shorter than
	// link_h_len + IP + TCP (and shorter than skb->len). Using protocol-aware
	// pull sizes (IPv4: 40/54B vs IPv6: 60/74B) avoids forcing
	// __pskb_pull_tail() paged-frag copies on IPv4 GSO/TSO SKBs whose headers
	// are already linear. Packets with IPv4 options or IPv6 extension headers
	// beyond data_end cleanly fall back to parse_transport_slow.
	{
		__u32 base_hdr = (skb->protocol == bpf_htons(ETH_P_IP))
					 ? (sizeof(struct iphdr) + sizeof(struct tcphdr))
					 : (sizeof(struct ipv6hdr) + sizeof(struct tcphdr));
		__u32 pull_size = (link_h_len == ETH_HLEN ? ETH_HLEN : 0) + base_hdr;
		__u32 linear_len = (__u32)((long)skb->data_end - (long)skb->data);

		if (pull_size > skb->len)
			pull_size = skb->len;
		if (linear_len < pull_size) {
			if (bpf_skb_pull_data(skb, pull_size))
				return -1;
		}
	}

	data = (void *)(long)skb->data;
	data_end = (void *)(long)skb->data_end;

	// Parse Ethernet header (or L3-only)
	if (link_h_len == ETH_HLEN) {
		struct ethhdr *eth_ptr = data;

		if ((void *)(eth_ptr + 1) > data_end)
			return -1;

		ethh->h_proto = eth_ptr->h_proto;
		__u16 *d16 = (__u16 *)ethh->h_dest;
		const __u16 *sd16 = (const __u16 *)eth_ptr->h_dest;
		d16[0] = pkt_load16(&sd16[0]);
		d16[1] = pkt_load16(&sd16[1]);
		d16[2] = pkt_load16(&sd16[2]);
		__u16 *s16 = (__u16 *)ethh->h_source;
		const __u16 *ss16 = (const __u16 *)eth_ptr->h_source;
		s16[0] = pkt_load16(&ss16[0]);
		s16[1] = pkt_load16(&ss16[1]);
		s16[2] = pkt_load16(&ss16[2]);
		offset += sizeof(struct ethhdr);
	} else {
		__builtin_memset(ethh, 0, sizeof(struct ethhdr));
		ethh->h_proto = skb->protocol;
	}

	// Parse IP header
	if (ethh->h_proto == bpf_htons(ETH_P_IP)) {
		struct iphdr *iph_ptr = data + offset;

		if ((void *)(iph_ptr + 1) > data_end)
			return -1;
		// Malformed IP header: ihl < 5 is invalid, no point falling back
		__u8 ihl = iphdr_ihl(iph_ptr);
		if (ihl < 5)
			return -EFAULT;

		__u8 l4proto = iph_ptr->protocol;
		__u32 ip_hdr_len = ihl * 4;
		__u32 l4_offset = offset + ip_hdr_len;

		// Write IPv4-mapped tuples directly into pkt->tuples, clearing only
		// the 64-bit IPv4-mapped prefix instead of zeroing the entire scratch.
		tuples->five.sip.u6_addr32[0] = 0;
		tuples->five.sip.u6_addr32[1] = 0;
		tuples->five.sip.u6_addr32[2] = bpf_htonl(0x0000ffff);
		tuples->five.sip.u6_addr32[3] = pkt_load32(&iph_ptr->saddr, link_h_len);
		tuples->five.dip.u6_addr32[0] = 0;
		tuples->five.dip.u6_addr32[1] = 0;
		tuples->five.dip.u6_addr32[2] = bpf_htonl(0x0000ffff);
		tuples->five.dip.u6_addr32[3] = pkt_load32(&iph_ptr->daddr, link_h_len);
		tuples->five.l4proto = l4proto;
		tuples->dscp = ipv4_get_dscp(iph_ptr);

		// First fragment carries L4 header; non-initial fragments fall back.
		// Read id and frag_off as volatile 16-bit loads so clang cannot fuse
		// them into an unaligned 32-bit load on L3-only hooks.
		__u16 frag_off = bpf_ntohs(pkt_load16(&iph_ptr->frag_off));

		if (unlikely((frag_off & 0x3FFF) != 0)) {
			pkt->frag_id = bpf_ntohs(pkt_load16(&iph_ptr->id));
			if ((frag_off & 0x1FFF) != 0)
				return PARSE_FRAGMENT;
			pkt->is_fragmented = 1;
		}

		return parse_l4_fast(data, data_end, l4_offset, link_h_len,
				     l4proto, pkt);
	}

	if (ethh->h_proto == bpf_htons(ETH_P_IPV6)) {
		struct ipv6hdr *ipv6h_ptr = data + offset;

		if ((void *)(ipv6h_ptr + 1) > data_end)
			return -1;

		/* Preserve version, traffic class, and flow label for DSCP extraction. */
		__u32 ipv6h_word0 = pkt_load32(ipv6h_ptr, link_h_len);

		tuples->dscp = ipv6_get_dscp_word0(ipv6h_word0);
		const __u32 *saddr_src = (const __u32 *)ipv6h_ptr->saddr.in6_u.u6_addr32;
		const __u32 *daddr_src = (const __u32 *)ipv6h_ptr->daddr.in6_u.u6_addr32;

		tuples->five.sip.u6_addr32[0] = pkt_load32(&saddr_src[0], link_h_len);
		tuples->five.sip.u6_addr32[1] = pkt_load32(&saddr_src[1], link_h_len);
		tuples->five.sip.u6_addr32[2] = pkt_load32(&saddr_src[2], link_h_len);
		tuples->five.sip.u6_addr32[3] = pkt_load32(&saddr_src[3], link_h_len);
		tuples->five.dip.u6_addr32[0] = pkt_load32(&daddr_src[0], link_h_len);
		tuples->five.dip.u6_addr32[1] = pkt_load32(&daddr_src[1], link_h_len);
		tuples->five.dip.u6_addr32[2] = pkt_load32(&daddr_src[2], link_h_len);
		tuples->five.dip.u6_addr32[3] = pkt_load32(&daddr_src[3], link_h_len);

		__u8 nexthdr = ipv6h_ptr->nexthdr;

		offset += sizeof(struct ipv6hdr);

		const __u8 *ext_hdr;

		for (int i = 0; i < IPV6_MAX_EXTENSIONS; i++) {
			if (nexthdr == IPPROTO_NONE)
				return -EFAULT;
			if (nexthdr == IPPROTO_FRAGMENT) {
				// First fragment still has L4; non-initial falls back.
				struct frag_hdr *fragh = data + offset;

				if ((void *)(fragh + 1) > data_end)
					return -1;
				__u16 frag_off = bpf_ntohs(pkt_load16(&fragh->frag_off));

				nexthdr = fragh->nexthdr;
				offset += sizeof(*fragh);
				if ((frag_off & 0xFFF8) != 0) {
					pkt->frag_id = bpf_ntohl(pkt_load32(&fragh->identification,
									    link_h_len));
					pkt->is_fragmented = 0;
					return PARSE_FRAGMENT;
				}
				if ((frag_off & 0x0001) && !pkt->is_fragmented) {
					pkt->frag_id = bpf_ntohl(pkt_load32(&fragh->identification,
									    link_h_len));
					pkt->is_fragmented = 1;
				}
				continue;
			}
			if (!is_extension_header(nexthdr))
				break;

			ext_hdr = data + offset;
			if ((void *)(ext_hdr + 2) > data_end)
				return -1;

			__u8 cur_hdr = nexthdr;

			nexthdr = ext_hdr[0];
			offset += ipv6_exthdr_len(cur_hdr, ext_hdr[1]);
		}

		if (is_extension_header(nexthdr))
			return -EFAULT;

		tuples->five.l4proto = nexthdr;

		return parse_l4_fast(data, data_end, offset, link_h_len,
				     nexthdr, pkt);
	}

	return 1;
}

// Slow-path fallback using bpf_skb_load_bytes.
// Keep as a global __noinline subprogram so the verifier checks its IPv6
// extension-header loop once instead of multiplying it across caller states.
__noinline int
parse_transport_slow(struct __sk_buff *skb, __u32 link_h_len)
{
	struct parsed_packet *pkt =
		bpf_map_lookup_elem(&pkt_scratch_map, &zero_key);

	if (!pkt)
		return -EFAULT;

	struct ethhdr *ethh = &pkt->ethh;
	struct tuples *tuples = &pkt->tuples;
	struct iphdr *iph = &pkt->iph;
	struct ipv6hdr *ipv6h = &pkt->ipv6h;

	__u32 offset = 0;
	int ret;

	pkt->l4_payload_offset = 0;
	pkt->frag_id = 0;
	pkt->is_fragmented = 0;

	if (link_h_len == ETH_HLEN) {
		ret = bpf_skb_load_bytes(skb, offset, ethh,
					 sizeof(struct ethhdr));
		if (ret)
			return 1;
		offset += sizeof(struct ethhdr);
	} else {
		__builtin_memset(ethh, 0, sizeof(struct ethhdr));
		ethh->h_proto = skb->protocol;
	}

	if (ethh->h_proto == bpf_htons(ETH_P_IP)) {
		ret = bpf_skb_load_bytes(skb, offset, iph,
					 sizeof(struct iphdr));
		if (ret)
			return -EFAULT;
		__u8 ihl = iphdr_ihl(iph);
		if (ihl < 5)
			return -EFAULT;

		tuples->five.sip.u6_addr32[0] = 0;
		tuples->five.sip.u6_addr32[1] = 0;
		tuples->five.sip.u6_addr32[2] = bpf_htonl(0x0000ffff);
		tuples->five.sip.u6_addr32[3] = iph->saddr;
		tuples->five.dip.u6_addr32[0] = 0;
		tuples->five.dip.u6_addr32[1] = 0;
		tuples->five.dip.u6_addr32[2] = bpf_htonl(0x0000ffff);
		tuples->five.dip.u6_addr32[3] = iph->daddr;
		tuples->five.l4proto = iph->protocol;
		tuples->dscp = ipv4_get_dscp(iph);

		// First fragment carries L4; non-initial falls back.
		__u16 frag_off = bpf_ntohs(iph->frag_off);

		if (unlikely((frag_off & 0x3FFF) != 0)) {
			pkt->frag_id = bpf_ntohs(iph->id);
			if ((frag_off & 0x1FFF) != 0)
				return PARSE_FRAGMENT;
			pkt->is_fragmented = 1;
		}

		offset += ihl * 4;
		return parse_l4_slow(skb, offset, iph->protocol, pkt);
	}

	if (ethh->h_proto == bpf_htons(ETH_P_IPV6)) {
		ret = bpf_skb_load_bytes(skb, offset, ipv6h,
					 sizeof(struct ipv6hdr));
		if (ret)
			return -EFAULT;

		__builtin_memcpy(&tuples->five.sip, &ipv6h->saddr,
				 IPV6_BYTE_LENGTH);
		__builtin_memcpy(&tuples->five.dip, &ipv6h->daddr,
				 IPV6_BYTE_LENGTH);
		tuples->dscp = ipv6_get_dscp(ipv6h);

		offset += sizeof(struct ipv6hdr);
		__u8 nexthdr = ipv6h->nexthdr;

		// Skip extension headers using bpf_skb_load_bytes
		for (int i = 0; i < IPV6_MAX_EXTENSIONS; i++) {
			if (nexthdr == IPPROTO_NONE)
				return -EFAULT;
			if (nexthdr == IPPROTO_FRAGMENT) {
				// First fragment still has L4; non-initial falls back.
				struct frag_hdr fragh = {};

				ret = bpf_skb_load_bytes(skb, offset, &fragh,
							 sizeof(fragh));
				if (ret)
					return -EFAULT;
				__u16 frag_off = bpf_ntohs(fragh.frag_off);

				nexthdr = fragh.nexthdr;
				offset += sizeof(fragh);
				if ((frag_off & 0xFFF8) != 0) {
					pkt->frag_id = bpf_ntohl(fragh.identification);
					pkt->is_fragmented = 0;
					return PARSE_FRAGMENT;
				}
				if ((frag_off & 0x0001) && !pkt->is_fragmented) {
					pkt->frag_id = bpf_ntohl(fragh.identification);
					pkt->is_fragmented = 1;
				}
				continue;
			}

			if (!is_extension_header(nexthdr))
				break;

			__u8 cur_hdr = nexthdr;
			__u8 ext_hdr[2];

			ret = bpf_skb_load_bytes(skb, offset, ext_hdr,
						 sizeof(ext_hdr));
			if (ret)
				return -EFAULT;

			nexthdr = ext_hdr[0];
			offset += ipv6_exthdr_len(cur_hdr, ext_hdr[1]);
		}

		if (is_extension_header(nexthdr))
			return -EFAULT;

		tuples->five.l4proto = nexthdr;
		return parse_l4_slow(skb, offset, nexthdr, pkt);
	}

	return 1;
}

// Try fast path first; fall back to slow path on -1.
static __always_inline int
parse_transport(struct __sk_buff *skb, __u32 link_h_len,
		struct parsed_packet *pkt)
{
	int ret = parse_transport_fast(skb, link_h_len, pkt);

	if (ret == -1)
		return parse_transport_slow(skb, link_h_len);
	return ret;
}


// Only work for first packet of a new connection.
static __always_inline bool
is_utp(const struct __sk_buff *skb, __u8 l4proto, __u32 offset)
{
	if (l4proto != IPPROTO_UDP || offset == 0 ||
	    offset > skb->len || skb->len - offset < 20)
		return false;

	__u8 header[2];
	int ret = bpf_skb_load_bytes(skb, offset, header, sizeof(header));

	if (ret)
		return false;

	__u8 typ = header[0] >> 4;
	__u8 version = header[0] & 0x0F;

	if (version != 1 || typ > 4)
		return false;

	__u8 extension = header[1];
	u32 timestamp_difference_microseconds;

	ret = bpf_skb_load_bytes(skb, offset + 8,
				 &timestamp_difference_microseconds,
				 sizeof(timestamp_difference_microseconds));
	if (ret)
		return false;
	if (timestamp_difference_microseconds != 0)
		return false; // This should be 0 for a new connection.

	offset += 20;

	for (int i = 0; i < UTP_MAX_EXTENSIONS; i++) {
		if (extension == 0)
			return offset <= skb->len;
		if (extension > 0x04)
			return false;

		ret = bpf_skb_load_bytes(skb, offset, header, sizeof(header));
		if (ret)
			return false;

		extension = header[0];
		offset += header[1] + sizeof(header);
	}
	return false;
}

// QUIC Long Header packets set the Header Form bit (0x80) in the first UDP
// payload byte (RFC 9000 §17.2) and carry at least 6 bytes for
// [flags(1), version(4), dcid_len(1)] (matching
// component/sniffing/quic.go:sniffQuicBlock). Userspace SniffUdp only extracts
// SNI from QUIC Initial long headers, so non-fragmented UDP packets failing
// this check cannot produce a sniffed domain and skip domain_bump_map lookups
// (unambiguous domain_routing_map matches still apply).
static __always_inline bool
udp_has_quic_long_header(const struct __sk_buff *skb, __u32 offset)
{
	__u8 first = 0;

	if (offset == 0 || offset > skb->len || skb->len - offset < 6)
		return false;
	if (bpf_skb_load_bytes(skb, offset, &first, sizeof(first)) != 0)
		return false;
	return (first & 0x80) != 0;
}


static __always_inline int
route_match_lpm(struct route_ctx *ctx, const struct match_set *match_set,
		struct lpm_key *lpm_key)
{
	struct map_lpm_type *lpm;
	__u32 lpm_idx = match_set->index;

	if (unlikely(lpm_idx >= MAX_LPM_SLOT_LEN)) {
		ctx->result = -EFAULT;
		return 1;
	}
	lpm_idx += (ctx->routing_slot & 1U) * MAX_LPM_SLOT_LEN;

	lpm = bpf_map_lookup_elem(&lpm_array_map, &lpm_idx);
	if (unlikely(!lpm)) {
		ctx->result = -EFAULT;
		return 1;
	}

	if (bpf_map_lookup_elem(lpm, lpm_key)) {
		// match_set hits.
		ctx->route_state |= ROUTE_STATE_GOOD_SUBRULE;
	}
	return 0;
}

static __always_inline struct lpm_key *
route_select_lpm_key(struct route_ctx *ctx, __u8 match_type)
{
	if (match_type == MatchType_Mac)
		return &ctx->lpm_key_mac;
	if (match_type == MatchType_IpSet)
		return &ctx->lpm_key_daddr;
	return &ctx->lpm_key_saddr;
}

static __always_inline int route_match_domain_set(struct route_ctx *ctx,
						  __u32 index)
{
	__u32 bitmap_word_idx = index / 32;

	if (unlikely(bitmap_word_idx >= MAX_MATCH_SET_LEN / 32)) {
		ctx->result = -EFAULT;
		return 1;
	}
	// Keep the mask opaque after the guard so clang cannot drop it and leave
	// the verifier indexing bitmap[] with an unbounded copy of route_loop_cb's
	// index register (clang 23 + Linux 6.12).
	barrier_var(bitmap_word_idx);
	bitmap_word_idx &= (MAX_MATCH_SET_LEN / 32) - 1;

	if (!ctx->domain_routing_cached) {
		struct domain_routing *domain_routing = bpf_map_lookup_elem(
			&domain_routing_map, ctx->lpm_key_daddr.data);
		if (domain_routing) {
			__builtin_memcpy(&ctx->domain_routing_cache,
					 domain_routing,
					 sizeof(ctx->domain_routing_cache));
		} else {
			ctx->route_state |= ROUTE_STATE_DOMAIN_ROUTING_ABSENT;
		}
		ctx->domain_routing_cached = true;
	}

	__u32 routing_word =
		(ctx->route_state & ROUTE_STATE_DOMAIN_ROUTING_ABSENT)
			? 0
			: ctx->domain_routing_cache.bitmap[bitmap_word_idx];

	if ((routing_word >> (index % 32)) & 1) {
		ctx->route_state |= ROUTE_STATE_GOOD_SUBRULE;
	} else {
		// dae_ppdn: also check domain_bump_map for partial domain matches
		// (full 128B bitmap cached once per packet in per-CPU route_ctx,
		// with a negative-lookup bit avoiding repeated hash probes).
		if (!ctx->domain_bump_cached) {
			struct domain_routing *domain_bump =
				bpf_map_lookup_elem(&domain_bump_map,
						    ctx->lpm_key_daddr.data);
			if (domain_bump) {
				__builtin_memcpy(&ctx->domain_bump_cache,
						 domain_bump,
						 sizeof(ctx->domain_bump_cache));
			} else {
				ctx->route_state |=
					ROUTE_STATE_DOMAIN_BUMP_ABSENT;
			}
			ctx->domain_bump_cached = true;
		}
		if (!(ctx->route_state & ROUTE_STATE_DOMAIN_BUMP_ABSENT) &&
		    ((ctx->domain_bump_cache.bitmap[bitmap_word_idx] >>
		      (index % 32)) &
		     1)) {
			ctx->route_state |= ROUTE_STATE_SUBRULE_BUMP;
		}
	}
	return 0;
}

static __always_inline int
route_eval_match(struct route_ctx *ctx, const struct match_set *match_set,
		 __u32 index, __u8 l4proto_type, __u8 ipversion_type,
		 const __u32 *pname, __u8 is_wan, __u8 dscp, __u32 ifindex)
{
	__u8 match_type = match_set->type;

	switch (match_type) {
	case MatchType_Mac:
	case MatchType_IpSet:
	case MatchType_SourceIpSet:
	{
		struct lpm_key *lpm_key = route_select_lpm_key(ctx, match_type);

#ifdef __DEBUG_ROUTING
		bpf_printk(
			"CHECK: lpm_key_map, match_set->type: %u, not: %d, outbound: %u",
			match_type, match_set->not, match_set->outbound);
		bpf_printk("\tip: %pI6", lpm_key->data);
#endif
		if (route_match_lpm(ctx, match_set, lpm_key))
			return 1;
		break;
	}
	case MatchType_Port:
	case MatchType_SourcePort:
	{
		__u16 check_port = match_type == MatchType_Port ? ctx->h_dport :
							      ctx->h_sport;
#ifdef __DEBUG_ROUTING
		bpf_printk(
			"CHECK: h_port_map, match_set->type: %u, not: %d, outbound: %u",
			match_type, match_set->not, match_set->outbound);
		bpf_printk("\tport: %u, range: [%u, %u]", check_port,
			   match_set->port_range.port_start,
			   match_set->port_range.port_end);
#endif
		if (check_port >= match_set->port_range.port_start &&
		    check_port <= match_set->port_range.port_end)
			ctx->route_state |= ROUTE_STATE_GOOD_SUBRULE;
		break;
	}
	case MatchType_L4Proto:
	case MatchType_IpVersion:
	{
		__u8 value = match_type == MatchType_L4Proto ? l4proto_type :
							      ipversion_type;
		__u8 mask = match_type == MatchType_L4Proto ?
				    match_set->l4proto_type :
				    match_set->ip_version;
#ifdef __DEBUG_ROUTING
		if (match_type == MatchType_L4Proto) {
			bpf_printk(
				"CHECK: l4proto, match_set->type: %u, not: %d, outbound: %u",
				match_type, match_set->not,
				match_set->outbound);
		} else {
			bpf_printk(
				"CHECK: ipversion, match_set->type: %u, not: %d, outbound: %u",
				match_type, match_set->not,
				match_set->outbound);
		}
#endif
		if (value & mask)
			ctx->route_state |= ROUTE_STATE_GOOD_SUBRULE;
		break;
	}
	case MatchType_DomainSet:
#ifdef __DEBUG_ROUTING
		bpf_printk(
			"CHECK: domain, match_set->type: %u, not: %d, outbound: %u",
			match_type, match_set->not, match_set->outbound);
#endif
		if (route_match_domain_set(ctx, index))
			return 1;
		break;
	case MatchType_ProcessName:
#ifdef __DEBUG_ROUTING
		bpf_printk(
			"CHECK: pname, match_set->type: %u, not: %d, outbound: %u",
			match_type, match_set->not, match_set->outbound);
#endif
		if (is_wan && equal16(match_set->pname, pname))
			ctx->route_state |= ROUTE_STATE_GOOD_SUBRULE;
		break;
	case MatchType_IfIndex:
		if (ifindex != 0 && ifindex == match_set->ifindex)
			ctx->route_state |= ROUTE_STATE_GOOD_SUBRULE;
		break;
	case MatchType_Dscp:
#ifdef __DEBUG_ROUTING
		bpf_printk(
			"CHECK: dscp, match_set->type: %u, not: %d, outbound: %u",
			match_type, match_set->not, match_set->outbound);
#endif
		if (dscp == match_set->dscp)
			ctx->route_state |= ROUTE_STATE_GOOD_SUBRULE;
		break;
	case MatchType_Fallback:
#ifdef __DEBUG_ROUTING
		bpf_printk("CHECK: hit fallback");
#endif
		ctx->route_state |= ROUTE_STATE_GOOD_SUBRULE;
		break;
	default:
#ifdef __DEBUG_ROUTING
		bpf_printk(
			"CHECK: <unknown>, match_set->type: %u, not: %d, outbound: %u",
			match_type, match_set->not, match_set->outbound);
#endif
		ctx->result = -EINVAL;
		return 1;
	}

	return 0;
}

static __always_inline int
route_finalize_match(struct route_ctx *ctx, const struct match_set *match_set)
{
	__u8 match_outbound = match_set->outbound;
	bool match_not = match_set->not;

#ifdef __DEBUG_ROUTING
	bpf_printk("good_subrule: %d, bad_rule: %d",
		   !!(ctx->route_state & ROUTE_STATE_GOOD_SUBRULE),
		   !!(ctx->route_state & ROUTE_STATE_BAD_RULE));
#endif
	if (match_outbound != OUTBOUND_LOGICAL_OR) {
		// This match_set reaches the end of subrule.
		if (!(ctx->route_state & ROUTE_STATE_GOOD_SUBRULE) &&
		    (ctx->route_state & ROUTE_STATE_SUBRULE_BUMP)) {
			// Shared IP hit domain_bump_map without a definite OR hit:
			// subrule is ambiguous for both positive and negated rules,
			// so defer to userspace sniffing unless another subrule fails.
			ctx->route_state |= ROUTE_STATE_DOMAIN_BUMP;
		} else if (!!(ctx->route_state & ROUTE_STATE_GOOD_SUBRULE) == match_not) {
			// This subrule does not hit.
			ctx->route_state |= ROUTE_STATE_BAD_RULE;
		}

		// Reset per-subrule state.
		ctx->route_state &= ~(ROUTE_STATE_GOOD_SUBRULE | ROUTE_STATE_SUBRULE_BUMP);
	}
#ifdef __DEBUG_ROUTING
	bpf_printk("_bad_rule: %d", !!(ctx->route_state & ROUTE_STATE_BAD_RULE));
#endif
	if ((match_outbound & OUTBOUND_LOGICAL_MASK) != OUTBOUND_LOGICAL_MASK) {
		// Tail of a rule (line).
		// Decide whether to hit.
		if (!(ctx->route_state & ROUTE_STATE_BAD_RULE)) {
#ifdef __DEBUG_ROUTING
			bpf_printk(
				"MATCHED: match_set->type: %u, match_set->not: %d",
				match_set->type, match_not);
#endif
			// An ambiguous domain match (shared IP in domain_bump_map) must
			// always be punted to the control plane for sniffing, even when
			// this rule is must_rules / must_direct / must_<group> or a prior
			// must_rules rule already set ROUTE_STATE_MUST. Preserve only the
			// already-established ROUTE_STATE_MUST bit (not match_set->must of
			// this unresolved rule).
			if (unlikely(ctx->route_state & ROUTE_STATE_DOMAIN_BUMP)) {
				bool established_must = !!(ctx->route_state & ROUTE_STATE_MUST);

				ctx->result =
					(__s64)OUTBOUND_CONTROL_PLANE_ROUTING |
					((__s64)match_set->mark << 8) |
					((__s64)established_must << 40);
#ifdef __DEBUG_ROUTING
				bpf_printk(
					"OUTBOUND_CONTROL_PLANE_ROUTING (domain_bump): %ld",
					ctx->result);
#endif
				return 1;
			}
			// DNS requests should routed by control plane if outbound is not
			// must_direct.
			if (unlikely(match_outbound == OUTBOUND_MUST_RULES)) {
				ctx->route_state |= ROUTE_STATE_MUST;
			} else {
				bool must = !!(ctx->route_state & ROUTE_STATE_MUST) ||
					    match_set->must;

				if (!must && (ctx->route_state & ROUTE_STATE_DNS_QUERY)) {
					ctx->result =
						(__s64)OUTBOUND_CONTROL_PLANE_ROUTING |
						((__s64)match_set->mark << 8) |
						((__s64)must << 40);
#ifdef __DEBUG_ROUTING
					bpf_printk(
						"OUTBOUND_CONTROL_PLANE_ROUTING: %ld",
						ctx->result);
#endif
					return 1;
				}
				ctx->result = (__s64)match_outbound |
					      ((__s64)match_set->mark << 8) |
					      ((__s64)must << 40);
#ifdef __DEBUG_ROUTING
				bpf_printk("outbound %u: %ld",
					   match_outbound, ctx->result);
#endif
				return 1;
			}
		}
		ctx->route_state &= ~(ROUTE_STATE_BAD_RULE | ROUTE_STATE_DOMAIN_BUMP);
	}
	return 0;
}

struct route_loop_ctx {
	struct route_ctx *work;
};

static __noinline int route_loop_cb(__u32 index, void *data)
{
	struct route_loop_ctx *loop = data;
	struct route_ctx *ctx = loop->work;
	struct match_set *match_set;
	__u8 l4proto_type = ctx->flag[0];
	__u8 ipversion_type = ctx->flag[1];
	const __u32 *pname = &ctx->flag[2];
	__u8 is_wan = ctx->is_wan;
	__u8 dscp = ctx->flag[6];
	__u32 ifindex_val = ctx->flag[7];

	// Rule is like: domain(suffix:baidu.com, suffix:google.com) && port(443) ->
	// proxy Subrule is like: domain(suffix:baidu.com, suffix:google.com) Match
	// set is like: suffix:baidu.com
	if (unlikely(index >= MAX_MATCH_SET_LEN)) {
		ctx->result = -EFAULT;
		return 1;
	}

	__u32 k = (ctx->routing_slot & 1U) * MAX_MATCH_SET_LEN + index;

	match_set = bpf_map_lookup_elem(&routing_map, &k);
	if (unlikely(!match_set)) {
		ctx->result = -EFAULT;
		return 1;
	}

	if (!(ctx->route_state &
	      (ROUTE_STATE_BAD_RULE | ROUTE_STATE_GOOD_SUBRULE))) {
		if (route_eval_match(ctx, match_set, index, l4proto_type,
				     ipversion_type, pname, is_wan, dscp,
				     ifindex_val))
			return 1;
	} else {
#ifdef __DEBUG_ROUTING
		bpf_printk("key(match_set->type): %llu", match_set->type);
		bpf_printk("Skip to judge. bad_rule: %d, good_subrule: %d",
			   !!(ctx->route_state & ROUTE_STATE_GOOD_SUBRULE),
			   !!(ctx->route_state & ROUTE_STATE_BAD_RULE));
#endif
	}

	return route_finalize_match(ctx, match_set);
}

static __noinline __s64 route(const __u32 *flag, const struct tuples_key *five,
			      const __be32 *mac)
{
#define _l4proto_type flag[0]
#define _ipversion_type flag[1]
#define _pname (&flag[2])
#define _dscp flag[6]
#define _ifindex flag[7]
#define _route_opts flag[8]

	struct route_ctx *ctx =
		bpf_map_lookup_elem(&route_ctx_scratch_map, &zero_key);

	if (!ctx)
		return -EFAULT;

	__builtin_memcpy(ctx->flag, flag, sizeof(ctx->flag));
	ctx->is_wan = (_route_opts & ROUTE_FLAG_IS_WAN) ? 1 : 0;
	ctx->result = -ENOEXEC;
	ctx->domain_routing_cached = false;
	ctx->domain_bump_cached = false;

	// Variables for further use.
	ctx->h_dport = bpf_ntohs(five->dport);
	ctx->h_sport = bpf_ntohs(five->sport);

	// Rule is like: domain(suffix:baidu.com, suffix:google.com) && port(443) ->
	// proxy Subrule is like: domain(suffix:baidu.com, suffix:google.com) Match
	// set is like: suffix:baidu.com
	ctx->route_state =
		(ctx->h_dport == 53 &&
		 (_l4proto_type & (L4ProtoType_UDP | L4ProtoType_TCP)))
		? ROUTE_STATE_DNS_QUERY
		: 0;
	if (_route_opts & ROUTE_FLAG_SKIP_DOMAIN_BUMP) {
		ctx->domain_bump_cached = true;
		ctx->route_state |= ROUTE_STATE_DOMAIN_BUMP_ABSENT;
	}

	ctx->lpm_key_saddr.trie_key.prefixlen = IPV6_BYTE_LENGTH * 8;
	ctx->lpm_key_daddr.trie_key.prefixlen = IPV6_BYTE_LENGTH * 8;
	ctx->lpm_key_mac.trie_key.prefixlen = IPV6_BYTE_LENGTH * 8;
	__builtin_memcpy(ctx->lpm_key_saddr.data, five->sip.u6_addr32,
			 IPV6_BYTE_LENGTH);
	__builtin_memcpy(ctx->lpm_key_daddr.data, five->dip.u6_addr32,
			 IPV6_BYTE_LENGTH);
	__builtin_memcpy(ctx->lpm_key_mac.data, mac, IPV6_BYTE_LENGTH);

	int ret;

	struct route_loop_ctx loop_ctx = {
		.work = ctx,
	};
	__u32 slot = 0;
	__u32 *active_slot_ptr =
		bpf_map_lookup_elem(&active_routing_epoch_map, &zero_key);

	if (active_slot_ptr)
		slot = *(const volatile __u32 *)active_slot_ptr & 1U;
	ctx->routing_slot = slot;

	__u32 active_rules_len = MAX_MATCH_SET_LEN;
	__u32 *rules_len_ptr =
		bpf_map_lookup_elem(&routing_meta_map, &slot);

	if (rules_len_ptr) {
		__u32 rules_len = *(const volatile __u32 *)rules_len_ptr;

		if (rules_len > 0 && rules_len <= MAX_MATCH_SET_LEN)
			active_rules_len = rules_len;
	}

	ret = bpf_loop(active_rules_len, route_loop_cb, &loop_ctx, 0);
	if (unlikely(ret < 0))
		return ret;
	if (ctx->result >= 0)
		return ctx->result;
#ifdef __DEBUG_ROUTING
	bpf_printk(
		"No match_set hits. Did coder forget to sync common/consts/ebpf.go with enum MatchType?");
#endif
	return -EPERM;
#undef _l4proto_type
#undef _ipversion_type
#undef _pname
#undef _dscp
#undef _ifindex
#undef _route_opts
}

/* get_dae0_ifindex returns the current dae0 ifindex, preferring the
 * runtime-updatable map over the frozen rodata constant. This allows
 * transparent recovery when dae0 is recreated with a new ifindex.
 */
static __always_inline __u32 get_dae0_ifindex(void)
{
	__u32 *val = bpf_map_lookup_elem(&dae_ifindex_map, &zero_key);

	if (val && *val)
		return *val;
	return PARAM.dae0_ifindex;
}

static __always_inline int redirect_to_control_plane_ingress(void)
{
	__u32 ifindex = get_dae0_ifindex();

	// bpf_redirect_peer requires kernel >= 6.8 (CVE-2025-37959 fix).
	if (PARAM.use_redirect_peer)
		return bpf_redirect_peer(ifindex, 0);
	return bpf_redirect(ifindex, 0);
}

static __always_inline int redirect_to_control_plane_egress(void)
{
	__u32 ifindex = get_dae0_ifindex();

	// bpf_redirect_peer() is NOT supported in egress direction.
	return bpf_redirect(ifindex, 0);
}

#define LISTENER_IDX_MARKER 0x100U

// Mix parsed 4-tuple fields (plus IPv6 word 2 so hosts sharing a ::1 IID still
// spread across listeners) into a deterministic slot index carried in skb->cb[4].
static __always_inline __u32
listener_index_marker(const struct tuples_key *five, __u32 reuseport)
{
	__u32 s = bpf_ntohl(five->sip.u6_addr32[3]);
	__u32 d = bpf_ntohl(five->dip.u6_addr32[3]);
	__u32 hi = bpf_ntohl(five->sip.u6_addr32[2] ^ five->dip.u6_addr32[2]);
	__u32 p = ((__u32)bpf_ntohs(five->sport) << 16) | bpf_ntohs(five->dport);
	__u32 h = (s + ((d << 8) | (d >> 24)) + ((p << 16) | (p >> 16))) ^ hi;

	return LISTENER_IDX_MARKER | (h % reuseport);
}

static __always_inline int assign_listener(struct __sk_buff *skb, __u8 l4proto)
{
	__u32 reuseport = PARAM.tproxy_reuseport;

	if (!reuseport)
		reuseport = 1;
	// Keys are interleaved: 2*i = i-th TCP slot, 2*i+1 = i-th UDP slot,
	// keeping key 0 (TCP) / key 1 (UDP) for the single-listener default.
	__u32 proto_bit = (l4proto == IPPROTO_TCP) ? 0 : 1;
	__u32 key = proto_bit;
	if (reuseport > 1) {
		__u32 idx = skb->cb[4] - LISTENER_IDX_MARKER;

		if (idx < reuseport) {
			key = idx * 2 + proto_bit;
		} else {
			// Fall back to packet hash when cb[4] is unset; packets
			// without an l4 hash land on slot 0.
			__u32 h = skb->hash;

			if (h)
				key = (h % reuseport) * 2 + proto_bit;
		}
	}

	struct bpf_sock *sk;
	sk = bpf_map_lookup_elem(&listen_socket_map, &key);
	if (!sk)
		return -1;

	int ret = bpf_sk_assign(skb, sk, 0);

	bpf_sk_release(sk);
	return ret;
}

static __always_inline void
fill_redirect_entry_from_forward_packet(__u32 ifindex, __u32 link_h_len,
					const struct ethhdr *ethh, __u8 from_wan,
					__u64 now_ns,
					struct redirect_entry *redirect_entry)
{
	__builtin_memset(redirect_entry, 0, sizeof(*redirect_entry));
	redirect_entry->ifindex = ifindex;
	redirect_entry->from_wan = from_wan;
	redirect_entry->last_seen_ns = now_ns;
	if (link_h_len == ETH_HLEN && ethh) {
		__builtin_memcpy(redirect_entry->smac, ethh->h_source, 6);
		__builtin_memcpy(redirect_entry->dmac, ethh->h_dest, 6);
	}
}

static __always_inline bool mac_eq6(const __u8 a[6], const __u8 b[6])
{
	__u32 a0, b0;
	__u16 a1, b1;

	__builtin_memcpy(&a0, a, 4);
	__builtin_memcpy(&b0, b, 4);
	__builtin_memcpy(&a1, a + 4, 2);
	__builtin_memcpy(&b1, b + 4, 2);
	return ((a0 ^ b0) | (__u32)(a1 ^ b1)) == 0;
}

static __always_inline int
publish_redirect_track_for_packet(struct __sk_buff *skb, __u32 link_h_len,
				  const struct tuples *tuples,
				  const struct ethhdr *ethh, __u8 from_wan,
				  __u64 now_ns)
{
	// tuples->five starts with {sip, dip} (verified by _Static_assert), which
	// matches struct redirect_tuple identically for both IPv4-mapped and IPv6
	// addresses populated by parse_packet.
	const struct redirect_tuple *key =
		(const struct redirect_tuple *)&tuples->five;
	struct redirect_entry *existing;

	// Fast path: redirect_track is portless ({sip, dip}). Avoid acquiring the
	// hash bucket spinlock via bpf_map_update_elem on every established packet
	// when the entry is already up to date.
	existing = bpf_map_lookup_elem(&redirect_track, key);
	if (existing && existing->ifindex == skb->ifindex &&
	    existing->from_wan == from_wan) {
		bool macs_match;

		if (link_h_len == ETH_HLEN && ethh) {
			macs_match = mac_eq6(existing->smac, ethh->h_source) &&
				     mac_eq6(existing->dmac, ethh->h_dest);
		} else {
			static const __u8 zero_mac[6] = {0};

			macs_match = mac_eq6(existing->smac, zero_mac) &&
				     mac_eq6(existing->dmac, zero_mac);
		}
		if (macs_match) {
			touch_last_seen_at(&existing->last_seen_ns,
					   get_now_ns(&now_ns));
			return 0;
		}
	}

	struct redirect_entry redirect_entry = {};
	long map_ret;

	fill_redirect_entry_from_forward_packet(skb->ifindex, link_h_len, ethh,
						from_wan, get_now_ns(&now_ns),
						&redirect_entry);

	map_ret = bpf_map_update_elem(&redirect_track, key,
				      &redirect_entry, BPF_ANY);
	if (map_ret) {
		note_dae_event(DAE_EVENT_REDIRECT_TRACK_WRITE_FAILED, 0,
			       (__s32)map_ret, 0);
		return (int)map_ret;
	}
	return 0;
}

static __always_inline int
rewrite_packet_for_control_plane(struct __sk_buff *skb, __u32 link_h_len,
				 __u8 from_wan)
{
	bool use_redirect_peer = PARAM.use_redirect_peer && !from_wan;
	int ret;

	if (!use_redirect_peer) {
		if (!link_h_len) {
			__u16 l3proto = skb->protocol;
			__u8 zero_mac[6] = {0};

			ret = bpf_skb_change_head(skb, sizeof(struct ethhdr), 0);
			if (ret) {
				bpf_printk("prep_redirect: bpf_skb_change_head failed: %d", ret);
				return ret;
			}
			ret = bpf_skb_store_bytes(skb, offsetof(struct ethhdr, h_proto),
						  &l3proto, sizeof(l3proto), 0);
			if (ret)
				return ret;
			ret = bpf_skb_store_bytes(skb, offsetof(struct ethhdr, h_source),
						  zero_mac, sizeof(zero_mac), 0);
			if (ret)
				return ret;
		}

		ret = bpf_skb_store_bytes(skb, offsetof(struct ethhdr, h_dest),
					  (void *)&PARAM.dae0peer_mac, 6, 0);
		if (ret)
			return ret;
	}
	return 0;
}

static __noinline int prep_redirect_to_control_plane(
	struct __sk_buff *skb, __u32 link_flags, const struct tuples *tuples,
	const struct ethhdr *ethh, __u64 now_ns)
{
	__u32 link_h_len = link_flags >> 1;
	__u8 from_wan = link_flags & 1;
	int ret = rewrite_packet_for_control_plane(skb, link_h_len, from_wan);

	if (ret)
		return ret;
	return publish_redirect_track_for_packet(skb, link_h_len, tuples, ethh,
						 from_wan, now_ns);
}

static __always_inline struct pid_pname *
lookup_sk_pid_pname(struct __sk_buff *skb)
{
	struct bpf_sock *sk = skb->sk;

	if (sk) {
		sk = bpf_sk_fullsock(sk);
		if (sk) {
			struct pid_pname *pp =
				bpf_sk_storage_get(&sk_pid_map, sk, NULL, 0);

			if (pp)
				return pp;
		}
	}
#ifdef __DAE_BPF_TEST
	{
		struct pid_pname *test_pp =
			bpf_map_lookup_elem(&test_pid_pname_map, &zero_key);
		if (test_pp && test_pp->pid)
			return test_pp;
	}
#endif
	return NULL;
}

static __always_inline bool pid_is_control_plane(struct __sk_buff *skb,
						 struct pid_pname **p)
{
	if (p)
		*p = NULL;
	// Fast O(1) exact opt-in mark bypass before sk_storage lookup:
	// dae's own outbound proxy sockets carry dae_socket_mark.
	if (PARAM.dae_socket_mark && skb->mark == PARAM.dae_socket_mark)
		return true;

	struct pid_pname *pid_pname = lookup_sk_pid_pname(skb);

	if (pid_pname) {
		if (p)
			*p = pid_pname;
		__u32 pid_tproxy = PARAM.control_plane_pid;

		if (!pid_tproxy) {
			bpf_printk("control_plane_pid is not set.");
			return false;
		}
		return pid_pname->pid == pid_tproxy;
	}
	// Miss-only fallback when sk_pid_map has no entry: avoids bypassing
	// routing for tracked non-dae local sockets that also carry bit 0x100.
	if ((skb->mark & 0x100) == 0x100)
		return true;
	return false;
}

// Maintain routing_tuples_map for a TCP flow resolved to OUTBOUND_DIRECT
// (either directly from routing rules or degraded to direct via
// check_connectivity_map):
//   - mark != 0: persist {OUTBOUND_DIRECT, mark} so subsequent packets keep the mark.
//   - mark == 0: evict any stale non-ACTIVE entry for a different SYN ISN so a
//     reused 4-tuple cannot remain stuck on an old proxy/closing entry.
// Returns 0 on success, -1 on map update failure (caller should drop packet).
static __always_inline int maintain_direct_tcp_tuple(
	struct parsed_packet *pkt,
	struct routing_result *routing_result,
	u8 l4proto,
	__u32 event_site)
{
	if (l4proto != IPPROTO_TCP)
		return 0;
	if (routing_result->mark != 0) {
		long update_ret = bpf_map_update_elem(&routing_tuples_map,
						      &pkt->tuples.five,
						      routing_result,
						      BPF_ANY);
		if (update_ret) {
			note_dae_event(DAE_EVENT_ROUTING_TUPLES_WRITE_FAILED, event_site,
				       (__s32)update_ret, l4proto);
			return -1;
		}
		return 0;
	}
	struct routing_result *old =
		bpf_map_lookup_elem(&routing_tuples_map, &pkt->tuples.five);
	if (old && old->state != STATE_ACTIVE &&
	    old->syn_seq != pkt->tcph.seq)
		bpf_map_delete_elem(&routing_tuples_map, &pkt->tuples.five);
	return 0;
}

// Returns 0 to continue, 1 for direct, 2 for block.
static __always_inline u32 check_connectivity_map(struct routing_result *routing_result, struct __sk_buff *skb, u8 l4proto) {
	if (routing_result->outbound >= OUTBOUND_MUST_RULES)
		return 0;
	__u32 idx = outbound_connectivity_key(routing_result->outbound, l4proto,
					      skb->protocol != bpf_htons(ETH_P_IP));

#if defined(__DEBUG_ROUTING) || defined(__PRINT_ROUTING_RESULT)
	bpf_printk("outbound_connectivity_query: outbound: %u, idx: %u, l4proto: %u", routing_result->outbound, idx, l4proto);
#endif

	__u32 *val = bpf_map_lookup_elem(&outbound_connectivity_map, &idx);
	if (!val || *val == OUTBOUND_CONNECTIVITY_UNSET) {
		return 1;
	}
	return *val - 1;
}

static __always_inline void
save_udp_routing_tuple(struct parsed_packet *pkt,
		       struct routing_result *routing_result,
		       bool use_lan_dns_key)
{
	long update_ret;
	if (unlikely(use_lan_dns_key)) {
		struct tuples_key lan_dns_key = pkt->tuples.five;
		lan_dns_key.sport = 0;
		update_ret = bpf_map_update_elem(&routing_tuples_map,
						 &lan_dns_key,
						 routing_result, BPF_ANY);
	} else {
		update_ret = bpf_map_update_elem(&routing_tuples_map,
						 &pkt->tuples.five,
						 routing_result, BPF_ANY);
	}

	if (update_ret) {
		note_dae_event(DAE_EVENT_ROUTING_TUPLES_WRITE_FAILED, 1,
			       (__s32)update_ret, IPPROTO_UDP);
	}
}

// crash_mode reports the configured unexpected-exit behavior. It is only
// consulted once the control plane is known to be gone.
static __always_inline __u8 crash_mode(void)
{
	__u8 *behavior = bpf_map_lookup_elem(&crash_behavior_map, &zero_key);
	return behavior ? *behavior : CRASH_BEHAVIOR_BYPASS;
}

static __always_inline void
fill_frag_key(const struct parsed_packet *pkt, struct frag_key *key)
{
	__builtin_memset(key, 0, sizeof(*key));
	key->sip = pkt->tuples.five.sip;
	key->dip = pkt->tuples.five.dip;
	key->frag_id = pkt->frag_id;
	// RFC 8200 reassembles IPv6 on (sip, dip, identification) alone; only
	// include l4proto for IPv4 datagrams. Check ethh.h_proto rather than
	// ::ffff:0:0/96 prefix so an IPv6 packet with an IPv4-mapped source
	// address cannot mismatch l4proto between first and trailing fragments.
	if (pkt->ethh.h_proto == bpf_htons(ETH_P_IP))
		key->l4proto = pkt->tuples.five.l4proto;
}

// Keep the 40-byte frag_key in its own BPF subprogram frame so do_tproxy
// stays comfortably under the 512-byte stack limit.
static __noinline bool
frag_verdict_is_condemned(const struct parsed_packet *pkt)
{
	struct frag_key key;
	struct frag_verdict *recorded;

	fill_frag_key(pkt, &key);
	recorded = bpf_map_lookup_elem(&frag_verdict_map, &key);
	if (!recorded)
		return false;
	return (bpf_ktime_get_ns() - recorded->ktime_ns) <= FRAG_VERDICT_TTL_NS;
}

static __noinline void
frag_verdict_record(const struct parsed_packet *pkt, int verdict)
{
	struct frag_key key;

	fill_frag_key(pkt, &key);
	if (verdict != TC_ACT_SHOT && verdict != TC_ACT_REDIRECT) {
		bpf_map_delete_elem(&frag_verdict_map, &key);
		return;
	}
	struct frag_verdict val = {
		.verdict = (__u32)verdict,
		.pad = 0,
		.ktime_ns = bpf_ktime_get_ns(),
	};
	bpf_map_update_elem(&frag_verdict_map, &key, &val, BPF_ANY);
}

static __always_inline int
do_tproxy_route_and_act(struct __sk_buff *skb, bool is_wan, u32 link_h_len,
			bool crashed, __u8 crash_behavior,
			struct pid_pname *pid_pname, struct parsed_packet *pkt)
{
	// Read parsed packet fields directly from per-CPU pkt_scratch_map instead
	// of copying ~90B (ethh/tuples/tcph/udph) onto the BPF stack on every packet.
	// parse_transport only returns 0 for TCP or UDP.
	__u64 now_ns = 0;
	__u8 l4proto = pkt->tuples.five.l4proto;
	__u32 l4_payload_offset = pkt->l4_payload_offset;

	// Backup for feature use.
	// 由于向helper function传递了skb, 一旦verifier无法推断出skb是否被修改, 则可能在访问skb时出现问题
	u16 protocol = skb->protocol;
	u32 ifindex = skb->ifindex;

	bool isdns = pkt->tuples.five.dport == bpf_htons(53);
	struct routing_result *routing_result = NULL;

	// DNS stays reachable in every crash mode: the control plane cannot answer
	// queries any more, and a LAN without name resolution is worse than the
	// leak these modes exist to prevent. Leaving the packet untouched keeps
	// whatever mark it already carries, so it follows its normal route.
	if (crashed && isdns)
		return TC_ACT_UNSPEC;
	if (crashed && crash_behavior == CRASH_BEHAVIOR_BLOCK)
		return TC_ACT_SHOT;

	__u8 tcp_flags = l4proto == IPPROTO_TCP ? tcphdr_flags(&pkt->tcph) : 0;
	bool is_tcp_syn = l4proto == IPPROTO_TCP &&
			  (tcp_flags & (TCP_FLAG_SYN | TCP_FLAG_ACK)) == TCP_FLAG_SYN;

	if (l4proto == IPPROTO_TCP && !is_tcp_syn) {
		// Established TCP Connection.
		routing_result = bpf_map_lookup_elem(&routing_tuples_map, &pkt->tuples.five);

		if (routing_result) {
			touch_last_seen_at(&routing_result->last_seen_ns,
					   get_now_ns(&now_ns));
			if (tcp_flags & (TCP_FLAG_FIN | TCP_FLAG_RST))
				routing_result->state = STATE_CLOSING;
			if (routing_result->outbound == OUTBOUND_DIRECT)
				goto direct;
			goto control_plane;
		}

		// A flow with no routing verdict was never classified by this
		// datapath: it may predate dae, have been bypassed at SYN time, or
		// come from the WAN side (firewall forwarding / router-local service).
		// Keep the historical pass-through even after a crash. A flow with a
		// recorded proxy verdict was handled above and is still blocked.
		return TC_ACT_UNSPEC;
	}

	bool use_lan_dns_key = isdns && !is_wan;
	if (l4proto == IPPROTO_UDP) {
		// Fast-path: per-flow full-5-tuple lookup. LAN clients share one
		// entry per client IP for DNS (sport=0), so all queries from the
		// same client get one verdict. WAN-egress traffic keeps its real
		// source port: local process verdicts can depend on pname and
		// must_direct rules, and a shared sport=0 entry under the WAN source
		// IP would let one process's verdict hijack other local processes'
		// DNS queries. Only copy the 40-byte key onto the stack when
		// rewriting sport=0 for LAN DNS; all other UDP packets look up
		// pkt->tuples.five directly.
		if (unlikely(use_lan_dns_key)) {
			struct tuples_key lan_dns_key = pkt->tuples.five;
			lan_dns_key.sport = 0;
			routing_result = bpf_map_lookup_elem(&routing_tuples_map, &lan_dns_key);
		} else {
			routing_result = bpf_map_lookup_elem(&routing_tuples_map, &pkt->tuples.five);
		}
		if (routing_result) {
			touch_last_seen_at(&routing_result->last_seen_ns,
					   get_now_ns(&now_ns));
			switch (routing_result->outbound) {
			case OUTBOUND_DIRECT:
				goto direct;
			case OUTBOUND_BLOCK:
				goto block;
			default:
				// Check connectivity — redirect based on alive state.
				// A group whose nodes are all down and that degrades to
				// direct (no_connectivity_behavior: direct) reports 1 here, so
				// such a flow counts as direct in a crash mode as well.
				if (!isdns) {
					switch (check_connectivity_map(routing_result, skb, l4proto)) {
					case 1:
						goto direct;
					case 2:
						goto block;
					}
				}
				goto control_plane;
			}
		}
	}

	// New Connection.
	// Fill route_params and call route().
	__u32 route_flag[9] = {};
	__be32 mac_be[4] = {
		0,
		0,
		bpf_htonl(((__u32)pkt->ethh.h_source[0] << 8) |
			  (__u32)pkt->ethh.h_source[1]),
		bpf_htonl(((__u32)pkt->ethh.h_source[2] << 24) |
			  ((__u32)pkt->ethh.h_source[3] << 16) |
			  ((__u32)pkt->ethh.h_source[4] << 8) |
			  (__u32)pkt->ethh.h_source[5]),
	};

	if (l4proto == IPPROTO_TCP) {
		route_flag[0] = L4ProtoType_TCP;
	} else {
		route_flag[0] = L4ProtoType_UDP;
		if (is_utp(skb, l4proto, l4_payload_offset))
			route_flag[0] |= L4ProtoType_uTP;
	}
	if (protocol == bpf_htons(ETH_P_IP))
		route_flag[1] = IpVersionType_4;
	else
		route_flag[1] = IpVersionType_6;
	if (pid_pname) {
		__builtin_memcpy(&route_flag[2],
				 pid_pname->pname,
				 TASK_COMM_LEN);
	}
	route_flag[6] = pkt->tuples.dscp;
	route_flag[7] = ifindex;
	route_flag[8] = is_wan ? ROUTE_FLAG_IS_WAN : 0;
	if (l4proto == IPPROTO_UDP && !isdns && !pkt->is_fragmented &&
	    !udp_has_quic_long_header(skb, l4_payload_offset))
		route_flag[8] |= ROUTE_FLAG_SKIP_DOMAIN_BUMP;

	// Route.
	__s64 s64_ret = route(route_flag, &pkt->tuples.five, mac_be);

	if (s64_ret < 0) {
		bpf_printk("shot routing: %d", s64_ret);
		return TC_ACT_SHOT;
	}

	// Fill routing result.
	struct routing_result r = { 0 };
	routing_result = &r;

	routing_result->outbound = s64_ret;
	routing_result->mark = s64_ret >> 8;
	routing_result->must = (s64_ret >> 40) & 1;
	routing_result->dscp = pkt->tuples.dscp;
	routing_result->ifindex = ifindex;
	__builtin_memcpy(routing_result->mac, pkt->ethh.h_source,
			 sizeof(routing_result->mac));
	if (pid_pname) {
		// Preserve the local process identity for userspace re-routing
		// (pname rules) and logging. LAN ingress has no process context.
		__builtin_memcpy(routing_result->pname, pid_pname->pname,
				 TASK_COMM_LEN);
		routing_result->pid = pid_pname->pid;
	}
	if (l4proto == IPPROTO_TCP) {
		// Record the SYN sequence number so a later pure SYN can tell a
		// retransmit/duplicate of this connection (same ISN) from a new
		// connection reusing the 4-tuple (different ISN).
		routing_result->syn_seq = pkt->tcph.seq;
	}
	routing_result->last_seen_ns = get_now_ns(&now_ns);

#if defined(__DEBUG_ROUTING) || defined(__PRINT_ROUTING_RESULT)
	if (is_wan) {
		if (l4proto == IPPROTO_TCP) {
			bpf_printk("tcp(wan): outbound: %u, target: %pI6:%u",
				   routing_result->outbound, pkt->tuples.five.dip.u6_addr32,
				bpf_ntohs(pkt->tuples.five.dport));
		} else {
			bpf_printk("udp(wan): outbound: %u, target: %pI6:%u",
				   routing_result->outbound, pkt->tuples.five.dip.u6_addr32,
				bpf_ntohs(pkt->tuples.five.dport));
		}
	} else {
		if (l4proto == IPPROTO_TCP) {
			bpf_printk("tcp(lan): outbound: %u, target: %pI6:%u",
				   routing_result->outbound, pkt->tuples.five.dip.u6_addr32,
				bpf_ntohs(pkt->tuples.five.dport));
		} else {
			bpf_printk("udp(lan): outbound: %u, target: %pI6:%u",
				   routing_result->outbound, pkt->tuples.five.dip.u6_addr32,
				bpf_ntohs(pkt->tuples.five.dport));
		}
	}
#endif

	// Save new UDP routing tuples once for all outcomes (direct, block,
	// connectivity-degraded, or proxied) while the control plane is alive.
	// Saving BEFORE connectivity degradation keeps the original user outbound
	// so later packets re-check connectivity and recover when the group returns.
	// Once crashed, skip writes so dropped flows do not pollute routing_tuples_map.
	if (!crashed && l4proto == IPPROTO_UDP)
		save_udp_routing_tuple(pkt, routing_result, use_lan_dns_key);

	// Direct / Block.
	switch (routing_result->outbound) {
	case OUTBOUND_DIRECT:
#if defined(__DEBUG_ROUTING) || defined(__PRINT_ROUTING_RESULT)
		bpf_printk("GO OUTBOUND_DIRECT");
#endif
		if (maintain_direct_tcp_tuple(pkt, routing_result, l4proto, 2))
			return TC_ACT_SHOT;
		goto direct;
	case OUTBOUND_BLOCK:
#if defined(__DEBUG_ROUTING) || defined(__PRINT_ROUTING_RESULT)
		bpf_printk("SHOT OUTBOUND_BLOCK");
#endif
		goto block;
	}

	if (!isdns) {
		// Check connectivity — redirect based on alive state.
		// A group degraded to direct (no_connectivity_behavior: direct)
		// reports 1 and is kept in a crash mode, matching what the control
		// plane would have done had it been alive.

		switch (check_connectivity_map(routing_result, skb, l4proto)) {
		case 1:
			routing_result->outbound = OUTBOUND_DIRECT;
			if (maintain_direct_tcp_tuple(pkt, routing_result, l4proto, 2))
				return TC_ACT_SHOT;
			goto direct;
		case 2:
			goto block;
		}
	}

	// Only flows the kernel can still prove direct are kept once the control
	// plane is gone; anything that would need it (proxied, sniffed, rerouted)
	// is dropped without inserting into routing_tuples_map.
	if (crashed)
		goto block;

	// Save proxy TCP traffic before handing off to control_plane.
	if (l4proto == IPPROTO_TCP) {
		long update_ret = bpf_map_update_elem(&routing_tuples_map,
						      &pkt->tuples.five, routing_result,
						      BPF_ANY);

		if (update_ret) {
			note_dae_event(DAE_EVENT_ROUTING_TUPLES_WRITE_FAILED, 3,
				       (__s32)update_ret, l4proto);
			return TC_ACT_SHOT;
		}
	}
control_plane:
	// A crash mode cannot hand anything to the control plane: reaching this
	// label with the daemon gone would redirect into a dead listener.
	if (crashed)
		goto block;
	// Assign to control plane.
	// Set cb[] before prep so dae0peer_ingress can filter on TPROXY_MARK.
	__u8 listener_l4 = l4proto == IPPROTO_UDP ? IPPROTO_UDP :
			   (is_tcp_syn ? IPPROTO_TCP : 0);

	skb->cb[0] = TPROXY_MARK;
	skb->cb[1] = listener_l4;
	if (PARAM.tproxy_reuseport > 1 && listener_l4 != 0)
		skb->cb[4] = listener_index_marker(&pkt->tuples.five,
						   PARAM.tproxy_reuseport);
	else
		skb->cb[4] = 0;
	if (prep_redirect_to_control_plane(skb,
					   (link_h_len << 1) | (is_wan ? 1 : 0),
					   &pkt->tuples, &pkt->ethh, now_ns))
		return TC_ACT_SHOT;
	// lan_ingress is a tc ingress hook where bpf_redirect_peer is valid;
	// wan_egress is a tc egress hook where it is not.
	if (is_wan)
		return redirect_to_control_plane_egress();
	return redirect_to_control_plane_ingress();

direct:
	skb->mark = routing_result->mark;
	return TC_ACT_UNSPEC;

block:
	return TC_ACT_SHOT;
}

// Routing and redirect the packet back.
static __always_inline int do_tproxy(struct __sk_buff *skb, bool is_wan, u32 link_h_len)
{
	// Fast-exit non-IP frames (ARP, LLDP, 802.1Q, EAPOL, etc.) before touching
	// exited_map, sk_pid_map, pkt_scratch_map, or bpf_skb_pull_data.
	if (skb->protocol != bpf_htons(ETH_P_IP) &&
	    skb->protocol != bpf_htons(ETH_P_IPV6))
		return TC_ACT_UNSPEC;

	// The control plane's exit is recorded by a tracepoint (handle_exit). What
	// the data path does next is a policy decision:
	//   bypass          - legacy behavior, everything keeps going (fail-open)
	//   block           - drop everything except DNS (fail-closed)
	//   respect_routing - keep the flows the kernel already classified as
	//                     direct (including a no_connectivity_behavior: direct
	//                     fallback) and established TCP flows with no routing
	//                     verdict; drop flows with a proxy verdict that would
	//                     have needed the control plane
	// The decision needs the parsed packet (DNS is recognized by port 53), so
	// the crash check happens below rather than returning here.
	bool crashed = false;
	__u8 crash_behavior = CRASH_BEHAVIOR_BYPASS;
	{
		__u8 *exited = bpf_map_lookup_elem(&exited_map, &zero_key);
		if (exited && *exited) {
			crashed = true;
			crash_behavior = crash_mode();
			if (crash_behavior == CRASH_BEHAVIOR_BYPASS)
				return TC_ACT_UNSPEC;
		}
	}

	struct pid_pname *pid_pname = NULL;

	if (is_wan && pid_is_control_plane(skb, &pid_pname)) {
		// From control plane. Direct.
		return TC_ACT_UNSPEC;
	}

	// Parse packet using scratch map + fast path.
	struct parsed_packet *pkt =
		bpf_map_lookup_elem(&pkt_scratch_map, &zero_key);

	if (!pkt)
		return TC_ACT_SHOT;

	int parse_ret = parse_transport(skb, link_h_len, pkt);
	if (parse_ret) {
		if (parse_ret < 0) {
			bpf_printk("do_tproxy parse error: %d, dropping", parse_ret);
			if (unlikely(pkt->is_fragmented))
				frag_verdict_record(pkt, TC_ACT_SHOT);
			return TC_ACT_SHOT;
		}
		// A non-initial fragment carries no L4 header, so it can never be
		// proven direct. Drop it in fail-closed crash modes, or when its
		// first fragment was recently blocked or redirected.
		if (parse_ret == PARSE_FRAGMENT) {
			if (crashed || frag_verdict_is_condemned(pkt))
				return TC_ACT_SHOT;
			return TC_ACT_UNSPEC;
		}
		if (unlikely(pkt->is_fragmented))
			frag_verdict_record(pkt, TC_ACT_UNSPEC);
		return TC_ACT_UNSPEC;
	}

	int verdict = do_tproxy_route_and_act(skb, is_wan, link_h_len,
					      crashed, crash_behavior,
					      pid_pname, pkt);
	if (unlikely(pkt->is_fragmented))
		frag_verdict_record(pkt, verdict);
	return verdict;
}

static __always_inline int do_lan_egress(struct __sk_buff *skb, u32 link_h_len)
{
	// Fast exit: do_lan_egress only drops locally-originated ICMPv6 NDP
	// Redirect packets. Skip >99.99% of LAN egress traffic before touching
	// any packet bytes.
	if (likely(skb->ingress_ifindex != NOWHERE_IFINDEX ||
		   skb->protocol != bpf_htons(ETH_P_IPV6)))
		return TC_ACT_UNSPEC;

	// Lightweight IPv6 + extension-header + ICMPv6 type check without
	// pkt_scratch_map or full parse_transport (never drops unrelated packets
	// on parse edge cases).
	__u32 offset = link_h_len;
	__u8 nexthdr = 0;

	if (bpf_skb_load_bytes(skb, offset + offsetof(struct ipv6hdr, nexthdr),
			       &nexthdr, sizeof(nexthdr)) < 0)
		return TC_ACT_UNSPEC;
	offset += sizeof(struct ipv6hdr);

	for (int i = 0; i < IPV6_MAX_EXTENSIONS; i++) {
		if (!is_extension_header(nexthdr))
			break;

		__u8 cur_hdr = nexthdr;
		__u8 ext_hdr[2] = {};

		if (bpf_skb_load_bytes(skb, offset, ext_hdr, sizeof(ext_hdr)) < 0)
			return TC_ACT_UNSPEC;
		nexthdr = ext_hdr[0];
		if (cur_hdr == IPPROTO_FRAGMENT) {
			__be16 frag_off = 0;

			if (bpf_skb_load_bytes(skb, offset + 2, &frag_off,
					       sizeof(frag_off)) < 0)
				return TC_ACT_UNSPEC;
			if ((bpf_ntohs(frag_off) & 0xFFF8) != 0)
				return TC_ACT_UNSPEC;
			offset += sizeof(struct frag_hdr);
			continue;
		}
		offset += ipv6_exthdr_len(cur_hdr, ext_hdr[1]);
	}

	if (nexthdr == IPPROTO_ICMPV6) {
		__u8 icmp6_type = 0;

		if (bpf_skb_load_bytes(skb, offset, &icmp6_type,
				       sizeof(icmp6_type)) == 0 &&
		    icmp6_type == NDP_REDIRECT)
			return TC_ACT_SHOT;
	}

	return TC_ACT_UNSPEC;
}

// Probe whether skb->network_header sits at offset ETH_HLEN (14) on an L3
// hook (e.g. ARPHRD_RAWIP/ARPHRD_NONE devices carrying Ethernet headers).
static __noinline __u32
network_header_at_eth_hlen(struct __sk_buff *skb, __u32 total_len)
{
	__u8 probe[2];

	if (total_len < ETH_HLEN + 1)
		return 0;
	if (total_len <= ETH_HLEN + 1 + 0xffff) {
		__u32 offset = total_len - ETH_HLEN - 1;

		// Relative to BPF_HDR_START_NET (nh = network_header - data):
		// len=1 succeeds iff nh <= ETH_HLEN; len=2 fails iff nh >= ETH_HLEN.
		// Compare against skb->len because bpf_skb_load_bytes_relative falls
		// back to skb_copy_bits across nonlinear paged fragments.
		if (bpf_skb_load_bytes_relative(skb, offset, probe, 1,
						BPF_HDR_START_NET) != 0)
			return 0;
		if (bpf_skb_load_bytes_relative(skb, offset, probe, 2,
						BPF_HDR_START_NET) == 0)
			return 0;
		return ETH_HLEN;
	}

	// For >64 KiB skbs (e.g. BIG TCP / IPv6 GSO) whose tail offset exceeds
	// bpf_skb_load_bytes_relative's 0xffff bound, match the leading 8 bytes
	// at BPF_HDR_START_NET against offset ETH_HLEN vs offset 0.
	__u64 net_head = 0, l2_pay = 0, l3_head = 0;

	if (bpf_skb_load_bytes_relative(skb, 0, &net_head, sizeof(net_head),
					BPF_HDR_START_NET) != 0)
		return 0;
	if (bpf_skb_load_bytes(skb, ETH_HLEN, &l2_pay, sizeof(l2_pay)) != 0)
		return 0;
	if (bpf_skb_load_bytes(skb, 0, &l3_head, sizeof(l3_head)) != 0)
		return 0;
	return (net_head == l2_pay && net_head != l3_head) ? ETH_HLEN : 0;
}

// Keep as a global __noinline subprogram so L3-vs-L2 probe states stay
// isolated from do_*_l2 / do_*_l3 verifier traversal.
__noinline __u32 l3_link_h_len(struct __sk_buff *skb)
{
	if (skb->protocol != bpf_htons(ETH_P_IP) &&
	    skb->protocol != bpf_htons(ETH_P_IPV6))
		return 0;

	__u32 total_len = skb->len;

	if (total_len < ETH_HLEN + 1)
		return 0;

	void *data = (void *)(long)skb->data;
	void *data_end = (void *)(long)skb->data_end;
	struct ethhdr *eth = data;
	__u16 h_proto = 0;

	if ((void *)(eth + 1) <= data_end) {
		h_proto = pkt_load16(&eth->h_proto);
	} else if (bpf_skb_load_bytes(skb, offsetof(struct ethhdr, h_proto),
				      &h_proto, sizeof(h_proto)) != 0) {
		return 0;
	}
	if (likely(h_proto != skb->protocol))
		return 0;
	return network_header_at_eth_hlen(skb, total_len);
}

// Keep L2 and L3 bodies in separate static __noinline subprograms so:
//   1. _l3 entry points do not stack L2 + L3 frames past the 512B limit;
//   2. link_h_len remains a compile-time constant (ETH_HLEN vs 0) for
//      ARCH_STRICT_ALIGN pkt_load32 proofs.
static __noinline int do_lan_egress_l2(struct __sk_buff *skb)
{
	return do_lan_egress(skb, ETH_HLEN);
}

static __noinline int do_lan_egress_l3(struct __sk_buff *skb)
{
	return do_lan_egress(skb, 0);
}

SEC("tc/lan_egress_l2")
int lan_egress_l2(struct __sk_buff *skb)
{
	return do_lan_egress_l2(skb);
}

SEC("tc/lan_egress_l3")
int lan_egress_l3(struct __sk_buff *skb)
{
	if (likely(skb->ingress_ifindex != NOWHERE_IFINDEX ||
		   skb->protocol != bpf_htons(ETH_P_IPV6)))
		return TC_ACT_UNSPEC;
	if (unlikely(l3_link_h_len(skb) == ETH_HLEN))
		return do_lan_egress_l2(skb);
	return do_lan_egress_l3(skb);
}

static __noinline int do_tproxy_lan_l2(struct __sk_buff *skb)
{
	return do_tproxy(skb, false, ETH_HLEN);
}

static __noinline int do_tproxy_lan_l3(struct __sk_buff *skb)
{
	return do_tproxy(skb, false, 0);
}

SEC("tc/lan_ingress_l2")
int lan_ingress_l2(struct __sk_buff *skb)
{
	return do_tproxy_lan_l2(skb);
}

SEC("tc/lan_ingress_l3")
int lan_ingress_l3(struct __sk_buff *skb)
{
	if (unlikely(l3_link_h_len(skb) == ETH_HLEN))
		return do_tproxy_lan_l2(skb);
	return do_tproxy_lan_l3(skb);
}

// We cannot modify the dest address here.
// So we redirect to dae0, using ingress path in dae0peer.
static __always_inline int do_tproxy_wan_egress(struct __sk_buff *skb, u32 link_h_len)
{
	// Skip packets not from localhost.
	if (skb->ingress_ifindex != NOWHERE_IFINDEX)
		return TC_ACT_UNSPEC;

	return do_tproxy(skb, true, link_h_len);
}

static __noinline int do_tproxy_wan_l2(struct __sk_buff *skb)
{
	return do_tproxy_wan_egress(skb, ETH_HLEN);
}

static __noinline int do_tproxy_wan_l3(struct __sk_buff *skb)
{
	return do_tproxy_wan_egress(skb, 0);
}

SEC("tc/wan_egress_l2")
int tproxy_wan_egress_l2(struct __sk_buff *skb)
{
	return do_tproxy_wan_l2(skb);
}

SEC("tc/wan_egress_l3")
int tproxy_wan_egress_l3(struct __sk_buff *skb)
{
	if (skb->ingress_ifindex != NOWHERE_IFINDEX)
		return TC_ACT_UNSPEC;
	if (unlikely(l3_link_h_len(skb) == ETH_HLEN))
		return do_tproxy_wan_l2(skb);
	return do_tproxy_wan_l3(skb);
}

// Proxy traffic.
SEC("tc/dae0peer_ingress")
int tproxy_dae0peer_ingress(struct __sk_buff *skb)
{
	// Only packets redirected from wan_egress or lan_ingress have this cb mark.
	if (skb->cb[0] != TPROXY_MARK)
		return TC_ACT_SHOT;

	/*
   * ip rule add fwmark 0x8000000/0x8000000 table 2023
   * ip route add local default dev lo table 2023
   * ip -6 rule add fwmark 0x8000000/0x8000000 table 2023
   * ip -6 route add local default dev lo table 2023

   * ip rule del fwmark 0x8000000/0x8000000 table 2023
   * ip route del local default dev lo table 2023
   * ip -6 rule del fwmark 0x8000000/0x8000000 table 2023
   * ip -6 route del local default dev lo table 2023
   */
	// TODO: 直接redirect到lo?
	skb->mark = TPROXY_MARK;
	bpf_skb_change_type(skb, PACKET_HOST);

	/* l4proto is stored in skb->cb[1] only for UDP and new TCP. As for
   * established TCP, kernel can take care of socket lookup, so just
   * return them to stack without calling bpf_sk_assign.
   */
	__u8 l4proto = skb->cb[1];

	if (l4proto != 0)
		assign_listener(skb, l4proto);
	return TC_ACT_OK;
}

// load_redirect_tuple_fast returns this code when it cannot safely parse via
// direct packet access and should fall back to bpf_skb_load_bytes.
#define LOAD_REDIRECT_TUPLE_FALLBACK 2

static __always_inline int
load_redirect_tuple_fast(struct __sk_buff *skb,
			 struct redirect_tuple *redirect_tuple)
{
	void *data, *data_end;

	// Only pull header bytes when the linear head is shorter than
	// ethhdr(14) + iphdr(20)/ipv6hdr(40) (and shorter than skb->len).
	{
		__u32 pull_size = (skb->protocol == bpf_htons(ETH_P_IP))
					  ? (ETH_HLEN + sizeof(struct iphdr))
					  : (ETH_HLEN + sizeof(struct ipv6hdr));
		__u32 linear_len = (__u32)((long)skb->data_end - (long)skb->data);

		if (pull_size > skb->len)
			pull_size = skb->len;
		if (linear_len < pull_size) {
			if (bpf_skb_pull_data(skb, pull_size))
				return LOAD_REDIRECT_TUPLE_FALLBACK;
		}
	}

	data = (void *)(long)skb->data;
	data_end = (void *)(long)skb->data_end;
	struct ethhdr *eth = data;

	if ((void *)(eth + 1) > data_end)
		return LOAD_REDIRECT_TUPLE_FALLBACK;
	if (eth->h_proto == bpf_htons(ETH_P_IP)) {
		struct iphdr *iph = data + ETH_HLEN;

		if ((void *)(iph + 1) > data_end)
			return LOAD_REDIRECT_TUPLE_FALLBACK;
		// Use IPv4-mapped IPv6 format with ffff marker to match insert side
		redirect_tuple->sip.u6_addr32[2] = bpf_htonl(0x0000ffff);
		redirect_tuple->sip.u6_addr32[3] = iph->daddr;
		redirect_tuple->dip.u6_addr32[2] = bpf_htonl(0x0000ffff);
		redirect_tuple->dip.u6_addr32[3] = iph->saddr;
		return 0;
	}
	if (eth->h_proto == bpf_htons(ETH_P_IPV6)) {
		struct ipv6hdr *ipv6h = data + ETH_HLEN;

		if ((void *)(ipv6h + 1) > data_end)
			return LOAD_REDIRECT_TUPLE_FALLBACK;
		__builtin_memcpy(&redirect_tuple->sip, &ipv6h->daddr,
				 sizeof(redirect_tuple->sip));
		__builtin_memcpy(&redirect_tuple->dip, &ipv6h->saddr,
				 sizeof(redirect_tuple->dip));
		return 0;
	}
	return 1;
}

static __always_inline int
load_redirect_tuple_slow(struct __sk_buff *skb,
			 struct redirect_tuple *redirect_tuple)
{
	int ret;

	if (skb->protocol == bpf_htons(ETH_P_IP)) {
		// Set ffff marker first for IPv4-mapped IPv6 format
		__u32 ffff_marker = bpf_htonl(0x0000ffff);

		redirect_tuple->sip.u6_addr32[2] = ffff_marker;
		redirect_tuple->dip.u6_addr32[2] = ffff_marker;

		ret = bpf_skb_load_bytes(skb,
					 ETH_HLEN + offsetof(struct iphdr, daddr),
					 &redirect_tuple->sip.u6_addr32[3],
					 sizeof(redirect_tuple->sip.u6_addr32[3]));
		if (ret)
			return ret;
		ret = bpf_skb_load_bytes(skb,
					 ETH_HLEN + offsetof(struct iphdr, saddr),
					 &redirect_tuple->dip.u6_addr32[3],
					 sizeof(redirect_tuple->dip.u6_addr32[3]));
		if (ret)
			return ret;
		return 0;
	}
	if (skb->protocol == bpf_htons(ETH_P_IPV6)) {
		ret = bpf_skb_load_bytes(skb,
					 ETH_HLEN + offsetof(struct ipv6hdr, daddr),
					 &redirect_tuple->sip,
					 sizeof(redirect_tuple->sip));
		if (ret)
			return ret;
		ret = bpf_skb_load_bytes(skb,
					 ETH_HLEN + offsetof(struct ipv6hdr, saddr),
					 &redirect_tuple->dip,
					 sizeof(redirect_tuple->dip));
		if (ret)
			return ret;
		return 0;
	}
	return 1;
}

static __always_inline int
load_redirect_tuple(struct __sk_buff *skb,
		    struct redirect_tuple *redirect_tuple)
{
	int ret = load_redirect_tuple_fast(skb, redirect_tuple);

	if (ret == LOAD_REDIRECT_TUPLE_FALLBACK)
		return load_redirect_tuple_slow(skb, redirect_tuple);
	return ret;
}

static __always_inline void pkt_store_mac(void *dst, const __u8 mac[6])
{
	volatile __u16 *d = dst;
	const __u16 *s = (const __u16 *)mac;

	d[0] = s[0];
	d[1] = s[1];
	d[2] = s[2];
}

// Reply traffic.
SEC("tc/dae0_ingress")
int tproxy_dae0_ingress(struct __sk_buff *skb)
{
	if (skb->protocol != bpf_htons(ETH_P_IP) &&
	    skb->protocol != bpf_htons(ETH_P_IPV6))
		return TC_ACT_OK;

	struct redirect_tuple redirect_tuple = {};
	int ret;

	ret = load_redirect_tuple(skb, &redirect_tuple);
	if (ret)
		return TC_ACT_OK;
	struct redirect_entry *redirect_entry =
		bpf_map_lookup_elem(&redirect_track, &redirect_tuple);

	if (!redirect_entry)
		return TC_ACT_OK;

	touch_last_seen(&redirect_entry->last_seen_ns);

	void *data = (void *)(long)skb->data;
	void *data_end = (void *)(long)skb->data_end;
	struct ethhdr *eth = data;

	if (likely((void *)(eth + 1) <= data_end)) {
		pkt_store_mac(eth->h_source, redirect_entry->dmac);
		pkt_store_mac(eth->h_dest, redirect_entry->smac);
	} else {
		bpf_skb_store_bytes(skb, offsetof(struct ethhdr, h_source),
				    redirect_entry->dmac,
				    sizeof(redirect_entry->dmac), 0);
		bpf_skb_store_bytes(skb, offsetof(struct ethhdr, h_dest),
				    redirect_entry->smac,
				    sizeof(redirect_entry->smac), 0);
	}
	__u32 type = redirect_entry->from_wan ? PACKET_HOST : PACKET_OTHERHOST;

	bpf_skb_change_type(skb, type);
	__u64 flags = redirect_entry->from_wan ? BPF_F_INGRESS : 0;

	return bpf_redirect(redirect_entry->ifindex, flags);
}

struct get_real_comm_ctx {
	char *arg_buf;
	u8 l;
};

static int __noinline get_real_comm_loop_cb(__u32 index, void *data)
{
	/*
	* For string like: /usr/lib/sddm/sddm-helper --socket /tmp/sddm-auth1
	* We extract "sddm-helper" from it.
	*/
	struct get_real_comm_ctx *ctx = (struct get_real_comm_ctx *)data;

	if (index >= MAX_ARG_LEN) // always false, just to make verifier happy
		return 1;
	if (unlikely(ctx->arg_buf[index] == '/'))
		ctx->l = index + 1;
	if (unlikely(ctx->arg_buf[index] == ' ' ||
		     ctx->arg_buf[index] == '\0')) {
		// Write to dst.
		ctx->arg_buf[index] = '\0';
		return 1;
	}
	return 0;
}

/// Parse command line arguments to get the real command name and tgid.
static __always_inline int get_pid_pname(struct pid_pname *pid_pname)
{
	int ret;

	// Fallback to bpf_get_current_comm when bpf_get_current_task is not
	// supported by the kernel (backport of upstream #995). Process names
	// may be truncated or less accurate in this degraded mode.
	if (!PARAM.has_bpf_get_current_task) {
		if (bpf_get_current_comm(&pid_pname->pname,
					 sizeof(pid_pname->pname)))
			__builtin_memset(pid_pname->pname, 0,
					 sizeof(pid_pname->pname));
		pid_pname->pid = bpf_get_current_pid_tgid() >> 32;
		return 0;
	}

	// Get pointer to args string.
	struct task_struct *task = (void *)bpf_get_current_task();
	char *args = (void *)BPF_CORE_READ(task, mm, arg_start);

	// Read args to buffer.
	char arg_buf[MAX_ARG_LEN]; // Allocate it out of ctx to pass CO-RE
	struct get_real_comm_ctx ctx = {};

	ctx.arg_buf = arg_buf;
	ret = bpf_core_read_user_str(arg_buf, MAX_ARG_LEN, args);
	if (unlikely(ret < 0)) {
		bpf_printk(
			"failed to read process name: bpf_core_read_user_str: %d",
			ret);
		return ret;
	}

	// Find range of command name.
	ret = bpf_loop(MAX_ARG_LEN, get_real_comm_loop_cb, &ctx, 0);
	if (unlikely(ret < 0))
		return ret;

	u8 offset = ctx.l;

	for (u8 i = 0; i < TASK_COMM_LEN; i++) {
		__u32 idx = offset + i;

		// Keep clang from splitting idx back into offset + i: a bottom-tested
		// loop leaves the counter unbounded inside the body, and a clang 23
		// build forms arg_buf + offset before the loop, so the checked value
		// and the load address become different values and the verifier
		// rejects the cgroup socket programs with "invalid variable-offset
		// read from stack". barrier_var (from the vendored bpf_helpers.h) is
		// an empty asm with a "+r" constraint and costs nothing at runtime.
		barrier_var(idx);
		if (idx < MAX_ARG_LEN && arg_buf[idx] != '\0') {
			pid_pname->pname[i] = arg_buf[idx];
		} else {
			pid_pname->pname[i] = '\0';
			break;
		}
	}

	// Pupulate tgid
	ret = bpf_core_read(&pid_pname->pid, sizeof(pid_pname->pid),
			    &task->tgid);
	if (unlikely(ret < 0)) {
		bpf_printk("failed to read pid: %d", ret);
		return ret;
	}
	return 0;
}

static __always_inline void capture_sk_pid_pname(struct bpf_sock *sk)
{
	if (unlikely(!sk))
		return;
	if (likely(!!bpf_sk_storage_get(&sk_pid_map, sk, NULL, 0)))
		return;

	struct pid_pname val = {};
	__u32 site = 1;

	if (get_pid_pname(&val)) {
		// Clear pname completely because equal16() compares all 16 bytes,
		// and fall back to pid-only so dae's own sockets never loop.
		__builtin_memset(val.pname, 0, sizeof(val.pname));
		val.pid = bpf_get_current_pid_tgid() >> 32;
		site = 2;
	}

	// Publish the complete value atomically via value arg; never mutate
	// through the returned pointer so concurrent TC readers never see a
	// partially initialized entry.
	if (bpf_sk_storage_get(&sk_pid_map, sk, &val,
			       BPF_SK_STORAGE_GET_F_CREATE)) {
#ifdef __PRINT_SETUP_PROCESS_CONNNECTION
		bpf_printk("setup_mapping: %s (%d)", val.pname, val.pid);
#endif
		return;
	}
	// A concurrent creator may have won publication while CREATE returned NULL.
	if (bpf_sk_storage_get(&sk_pid_map, sk, NULL, 0))
		return;

	// bpf_sk_storage_get only returns NULL on failure (e.g. -ENOMEM, -EBUSY
	// during socket teardown, or -EINVAL); report -ENOMEM as a sentinel.
	note_dae_event(DAE_EVENT_SK_PID_WRITE_FAILED, site, -ENOMEM, 0);
}

static __always_inline int
capture_sock_addr_pid_pname(struct bpf_sock_addr *ctx)
{
	struct bpf_sock *sk = ctx->sk;

	if (unlikely(!sk))
		return 1;
	if (PARAM.dae_socket_mark && sk->mark == PARAM.dae_socket_mark)
		return 1;
	capture_sk_pid_pname(sk);
	return 1;
}

// Create per-socket pid, pname storage.
SEC("cgroup/sock_create")
int tproxy_wan_cg_sock_create(struct bpf_sock *sk)
{
	capture_sk_pid_pname(sk);
	return 1;
}

SEC("cgroup/connect4")
int tproxy_wan_cg_connect4(struct bpf_sock_addr *ctx)
{
	return capture_sock_addr_pid_pname(ctx);
}

SEC("cgroup/connect6")
int tproxy_wan_cg_connect6(struct bpf_sock_addr *ctx)
{
	return capture_sock_addr_pid_pname(ctx);
}

SEC("cgroup/sendmsg4")
int tproxy_wan_cg_sendmsg4(struct bpf_sock_addr *ctx)
{
	return capture_sock_addr_pid_pname(ctx);
}

SEC("cgroup/sendmsg6")
int tproxy_wan_cg_sendmsg6(struct bpf_sock_addr *ctx)
{
	return capture_sock_addr_pid_pname(ctx);
}

// Keep IPv4/IPv6 sock_ops ctx reads in separate static __noinline subprograms
// with volatile word loads so LLVM cannot merge them into a modified ctx ptr
// (rejected by Linux 6.12+ verifiers).
static __noinline void
fill_sock_ops_addrs_v4(const struct bpf_sock_ops *ops, struct tuples_key *key)
{
	__be32 remote = *(const volatile __u32 *)&ops->remote_ip4;
	__be32 local = *(const volatile __u32 *)&ops->local_ip4;
	__be32 v4mapped = bpf_htonl(0x0000ffff);

	key->sip.u6_addr32[0] = 0;
	key->sip.u6_addr32[1] = 0;
	key->sip.u6_addr32[2] = v4mapped;
	key->sip.u6_addr32[3] = remote;
	key->dip.u6_addr32[0] = 0;
	key->dip.u6_addr32[1] = 0;
	key->dip.u6_addr32[2] = v4mapped;
	key->dip.u6_addr32[3] = local;
}

static __noinline void
fill_sock_ops_addrs_v6(const struct bpf_sock_ops *ops, struct tuples_key *key)
{
	key->sip.u6_addr32[0] = *(const volatile __u32 *)&ops->remote_ip6[0];
	key->sip.u6_addr32[1] = *(const volatile __u32 *)&ops->remote_ip6[1];
	key->sip.u6_addr32[2] = *(const volatile __u32 *)&ops->remote_ip6[2];
	key->sip.u6_addr32[3] = *(const volatile __u32 *)&ops->remote_ip6[3];
	key->dip.u6_addr32[0] = *(const volatile __u32 *)&ops->local_ip6[0];
	key->dip.u6_addr32[1] = *(const volatile __u32 *)&ops->local_ip6[1];
	key->dip.u6_addr32[2] = *(const volatile __u32 *)&ops->local_ip6[2];
	key->dip.u6_addr32[3] = *(const volatile __u32 *)&ops->local_ip6[3];
}

// Root-cgroup sock_ops hook: bind the SYN's routing_result directly onto the
// accepted child socket's SK_STORAGE inside daens after checking its ISN.
SEC("sockops")
int tproxy_tcp_passive(struct bpf_sock_ops *ops)
{
	if (ops->op != BPF_SOCK_OPS_PASSIVE_ESTABLISHED_CB)
		return 1;

	__u64 owned_cookie = PARAM.daens_netns_cookie;

	if (!owned_cookie || bpf_get_netns_cookie(ops) != owned_cookie)
		return 1;

	struct bpf_sock *sk = ops->sk;

	if (!sk)
		return 1;

	struct tuples_key key = {};

	// remote_port is always network-order shifted into the high 16b on LE and
	// low 16b on BE (i.e. bpf_htonl((__u32)host_port)); local_port is host-order.
	key.sport = bpf_htons((__u16)bpf_ntohl(ops->remote_port));
	key.dport = bpf_htons((__u16)ops->local_port);
	key.l4proto = IPPROTO_TCP;

	switch (ops->family) {
	case AF_INET:
		fill_sock_ops_addrs_v4(ops, &key);
		break;
	case AF_INET6:
		fill_sock_ops_addrs_v6(ops, &key);
		break;
	default:
		return 1;
	}

	struct routing_result *rr =
		bpf_map_lookup_elem(&routing_tuples_map, &key);

	if (!rr)
		return 1;
	if (rr->outbound == OUTBOUND_DIRECT || rr->outbound == OUTBOUND_BLOCK)
		return 1;
	// ops->rcv_nxt is host-order (ISN + 1 with TFO disabled); syn_seq is __be32.
	if (rr->syn_seq != bpf_htonl(ops->rcv_nxt - 1))
		return 1;

	struct tcp_socket_binding binding = {};

	binding.tuples = key;
	binding.result = *rr;
	binding.kind = TCP_BINDING_CHILD;

	if (bpf_sk_storage_get(&tcp_socket_binding_map, sk, &binding,
			       BPF_SK_STORAGE_GET_F_CREATE))
		return 1;
	if (bpf_sk_storage_get(&tcp_socket_binding_map, sk, NULL, 0))
		return 1;
	note_dae_event(DAE_EVENT_TCP_BINDING_WRITE_FAILED, 0, -ENOMEM,
		       IPPROTO_TCP);
	return 1;
}

SEC("tp/sched/sched_process_exit")
int handle_exit(struct trace_event_raw_sched_process_template* ctx)
{
    /* get PID and TID of exiting thread/process */
    __u64 id = bpf_get_current_pid_tgid();
    __u32 pid = id >> 32;
    __u32 tid = id;

    /* ignore thread exits */
    if (pid != tid)
		return 0;

	if (pid == PARAM.control_plane_pid) {
		__u8 exited = 1;
		bpf_map_update_elem(&exited_map, &zero_key, &exited, BPF_ANY);
	}
	return 0;
}

SEC("license") const char __license[] = "Dual BSD/GPL";
