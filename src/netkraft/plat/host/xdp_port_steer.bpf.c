/* NetKraft selective XDP port-steering eBPF program.
 *
 * Redirects frames matching configured TCP or UDP destination ports (and
 * optional IPv4 or IPv6 VIP) to xsks_map[rx_queue_index]. Passes SSH, DNS,
 * routing, and all other traffic to the Linux kernel with XDP_PASS.
 *
 * Compiled with clang -O2 -g -target bpf against Linux UAPI headers only.
 */
#include "bpf_helpers_min.h"

#include <linux/if_ether.h>
#include <linux/in.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/tcp.h>
#include <linux/udp.h>

#define NK_XDP_CFG_ENABLED   (1u << 0)
#define NK_XDP_CFG_STEER_ARP (1u << 1)
#define NK_XDP_CFG_HAS_VIP6  (1u << 2)

#define NK_XDP_PORT_TCP (1u << 0)
#define NK_XDP_PORT_UDP (1u << 1)

#define NK_ETH_P_8021Q  0x8100
#define NK_ETH_P_8021AD 0x88A8

struct nk_xdp_steer_cfg {
	__u32 vip4_be;
	__u32 flags;
	__u32 vip6_be[4];
};

struct nk_vlan_hdr {
	__be16 h_vlan_TCI;
	__be16 h_vlan_encapsulated_proto;
};

struct {
	__uint(type, BPF_MAP_TYPE_XSKMAP);
	__uint(max_entries, 64);
	__type(key, __u32);
	__type(value, __u32);
} xsks_map SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 65536);
	__type(key, __u32);
	__type(value, __u8);
} ports_map SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct nk_xdp_steer_cfg);
} cfg_map SEC(".maps");

SEC("xdp")
int netkraft_xdp_port_steer(struct xdp_md *ctx)
{
	void *data = (void *)(long)ctx->data;
	void *data_end = (void *)(long)ctx->data_end;
	__u32 zero = 0;
	struct nk_xdp_steer_cfg *cfg;
	struct ethhdr *eth;
	__u16 h_proto;
	void *l3;
	__u8 l4_proto = 0;
	void *l4 = 0;
	__u8 want_bit = 0;
	__u32 dport = 0;
	__u8 *port_mask;

	cfg = bpf_map_lookup_elem(&cfg_map, &zero);
	if (!cfg || (cfg->flags & NK_XDP_CFG_ENABLED) == 0)
		return XDP_PASS;

	eth = data;
	if ((void *)(eth + 1) > data_end)
		return XDP_PASS;

	h_proto = nk_ntohs(eth->h_proto);
	l3 = (void *)(eth + 1);

	/* Unwrap a single 802.1Q or 802.1AD VLAN tag when present. */
	if (h_proto == NK_ETH_P_8021Q || h_proto == NK_ETH_P_8021AD) {
		struct nk_vlan_hdr *vh = l3;
		if ((void *)(vh + 1) > data_end)
			return XDP_PASS;
		h_proto = nk_ntohs(vh->h_vlan_encapsulated_proto);
		l3 = (void *)(vh + 1);
	}

	if (h_proto == ETH_P_ARP) {
		if ((cfg->flags & NK_XDP_CFG_STEER_ARP) != 0)
			return bpf_redirect_map(&xsks_map, 0, XDP_PASS);
		return XDP_PASS;
	}

	if (h_proto == ETH_P_IP) {
		struct iphdr *ip = l3;
		__u32 ihl_bytes;
		if ((void *)(ip + 1) > data_end)
			return XDP_PASS;
		if (ip->ihl < 5)
			return XDP_PASS;
		ihl_bytes = (__u32)ip->ihl * 4u;
		if ((void *)((__u8 *)ip + ihl_bytes) > data_end)
			return XDP_PASS;
		if (cfg->vip4_be != 0 && ip->daddr != cfg->vip4_be)
			return XDP_PASS;
		/* Pass fragmented IPv4 packets to the kernel stack. */
		if ((ip->frag_off & nk_htons(0x3FFF)) != 0)
			return XDP_PASS;
		l4_proto = ip->protocol;
		l4 = (void *)((__u8 *)ip + ihl_bytes);
	} else if (h_proto == ETH_P_IPV6) {
		struct ipv6hdr *ip6 = l3;
		if ((void *)(ip6 + 1) > data_end)
			return XDP_PASS;
		if ((cfg->flags & NK_XDP_CFG_HAS_VIP6) != 0) {
			if (ip6->daddr.in6_u.u6_addr32[0] != cfg->vip6_be[0]
					|| ip6->daddr.in6_u.u6_addr32[1] != cfg->vip6_be[1]
					|| ip6->daddr.in6_u.u6_addr32[2] != cfg->vip6_be[2]
					|| ip6->daddr.in6_u.u6_addr32[3] != cfg->vip6_be[3])
				return XDP_PASS;
		}
		l4_proto = ip6->nexthdr;
		l4 = (void *)(ip6 + 1);
	} else {
		return XDP_PASS;
	}

	if (l4_proto == IPPROTO_TCP) {
		struct tcphdr *th = l4;
		if ((void *)(th + 1) > data_end)
			return XDP_PASS;
		dport = nk_ntohs(th->dest);
		want_bit = NK_XDP_PORT_TCP;
	} else if (l4_proto == IPPROTO_UDP) {
		struct udphdr *uh = l4;
		if ((void *)(uh + 1) > data_end)
			return XDP_PASS;
		dport = nk_ntohs(uh->dest);
		want_bit = NK_XDP_PORT_UDP;
	} else {
		return XDP_PASS;
	}

	port_mask = bpf_map_lookup_elem(&ports_map, &dport);
	if (port_mask && (*port_mask & want_bit) != 0)
		return bpf_redirect_map(&xsks_map, ctx->rx_queue_index, XDP_PASS);

	return XDP_PASS;
}

char _license[] SEC("license") = "Dual BSD/GPL";
