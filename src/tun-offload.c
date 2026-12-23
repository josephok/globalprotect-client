/*
 * GlobalProtect VPN client
 * Copyright © 2026 Joseph Wu <wuyonggao@gmail.com>
 *
 * TUN device offload (Linux): TCP/UDP GSO on the read side and GRO on the
 * write side, using IFF_VNET_HDR and the virtio_net_hdr framing.
 *
 * This program is free software; you can redistribute it and/or modify it
 * under the terms of the GNU Lesser General Public License version 2.1,
 * as published by the Free Software Foundation.
 *
 * This program is distributed in the hope that it will be useful, but
 * WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * Lesser General Public License for more details.
 *
 * The coalescing rules follow wireguard-go (tun/offload_linux.go, tun/tun_linux.go).
 * https://github.com/WireGuard/wireguard-go/tree/master/tun
 */

#include <config.h>

#include "openconnect-internal.h"

#include <errno.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/ioctl.h>
#include <sys/uio.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <linux/if_tun.h>
#include <linux/virtio_net.h>

#ifndef VIRTIO_NET_HDR_GSO_UDP_L4
#define VIRTIO_NET_HDR_GSO_UDP_L4 5
#endif

#define VNET_HDR_LEN	((int)sizeof(struct virtio_net_hdr))
#define MAX_IP_PKT	65535
#define READ_BUF_SIZE	(VNET_HDR_LEN + MAX_IP_PKT + 1)
#define GRO_BATCH	64
#define GRO_MAX_SEGS	64
#define MAX_HDRS	(60 + 60)

#define TCP_FIN		0x01
#define TCP_PSH		0x08
#define TCP_ACK		0x10
#define TCP_CWR		0x80

/* Internet checksum helpers. Sums are accumulated over the bytes in
 * native-endian 16-bit units; the byte-order independence of the
 * ones-complement sum (RFC 1071) means the folded result can be stored
 * back as-is. Values that are not read from packet bytes (protocol and
 * length of the pseudo header) must be given in network order. */

static uint64_t sum_bytes(const uint8_t *p, size_t n, uint64_t sum)
{
	while (n >= 4) {
		uint32_t v;

		memcpy(&v, p, 4);
		sum += v;
		p += 4;
		n -= 4;
	}
	if (n >= 2) {
		uint16_t v;

		memcpy(&v, p, 2);
		sum += v;
		p += 2;
		n -= 2;
	}
	if (n) {
		uint16_t v = 0;

		memcpy(&v, p, 1);
		sum += v;
	}
	return sum;
}

static uint16_t fold(uint64_t sum)
{
	while (sum >> 16)
		sum = (sum & 0xffff) + (sum >> 16);
	return sum;
}

static uint64_t pseudo_sum(int proto, const uint8_t *addrs, int alen, int tlen)
{
	uint64_t sum = sum_bytes(addrs, alen * 2, 0);

	return sum + htons(proto) + htons(tlen);
}

static void store16(uint8_t *p, uint16_t v)
{
	memcpy(p, &v, 2);
}

static void put_be16(uint8_t *p, unsigned int v)
{
	p[0] = v >> 8;
	p[1] = v;
}

static unsigned int get_be16(const uint8_t *p)
{
	return (p[0] << 8) | p[1];
}

static uint32_t get_be32(const uint8_t *p)
{
	return ((uint32_t)p[0] << 24) | (p[1] << 16) | (p[2] << 8) | p[3];
}

static void put_be32(uint8_t *p, uint32_t v)
{
	p[0] = v >> 24;
	p[1] = v >> 16;
	p[2] = v >> 8;
	p[3] = v;
}

/****************************************************************************/
/* Setup */

int tun_offload_setup(struct openconnect_info *vpninfo, int fd)
{
	unsigned int off = TUN_F_CSUM | TUN_F_TSO4 | TUN_F_TSO6;

	free(vpninfo->tun_rdbuf);
	vpninfo->tun_rdbuf = malloc(READ_BUF_SIZE);
	if (!vpninfo->tun_rdbuf)
		return -ENOMEM;

	vpninfo->tun_udp_gro = 0;
#ifdef TUN_F_USO4
	if (!ioctl(fd, TUNSETOFFLOAD, off | TUN_F_USO4 | TUN_F_USO6)) {
		vpninfo->tun_udp_gro = 1;
		vpn_progress(vpninfo, PRG_DEBUG, _("TUN offload enabled: TCP and UDP GSO/GRO\n"));
		return 0;
	}
#endif
	if (!ioctl(fd, TUNSETOFFLOAD, off)) {
		vpn_progress(vpninfo, PRG_DEBUG, _("TUN offload enabled: TCP GSO/GRO\n"));
		return 0;
	}
	vpn_progress(vpninfo, PRG_DEBUG,
		     _("TUN offload not available: %s\n"), strerror(errno));
	return 0;
}

void tun_offload_free(struct openconnect_info *vpninfo)
{
	if (vpninfo->tun_vnet)
		vpn_progress(vpninfo, PRG_DEBUG,
			     _("TUN offload stats: GSO split %lu packets into %lu, GRO merged %lu packets into %lu, %lu dropped\n"),
			     vpninfo->tun_gso_in, vpninfo->tun_gso_out,
			     vpninfo->tun_gro_in, vpninfo->tun_gro_out,
			     vpninfo->tun_drops);
	vpninfo->tun_gso_in = vpninfo->tun_gso_out = 0;
	vpninfo->tun_gro_in = vpninfo->tun_gro_out = vpninfo->tun_drops = 0;
	free(vpninfo->tun_rdbuf);
	vpninfo->tun_rdbuf = NULL;
	vpninfo->tun_vnet = 0;
	vpninfo->tun_udp_gro = 0;
}

/****************************************************************************/
/* Read side: GSO segmentation */

static int queue_segment(struct openconnect_info *vpninfo, struct pkt **ret,
			 int len)
{
	int size = len > vpninfo->ip_info.mtu ? len : vpninfo->ip_info.mtu;
	struct pkt *pkt = alloc_pkt(vpninfo, size + vpninfo->pkt_trailer);

	if (!pkt) {
		vpn_progress(vpninfo, PRG_ERR, _("Allocation failed\n"));
		return -1;
	}
	pkt->len = len;
	vpninfo->stats.tx_pkts++;
	vpninfo->stats.tx_bytes += len;
	queue_packet(&vpninfo->outgoing_queue, pkt);
	*ret = pkt;
	return 0;
}

static int queue_plain(struct openconnect_info *vpninfo, const uint8_t *in,
		       int len)
{
	struct pkt *pkt;

	if (queue_segment(vpninfo, &pkt, len))
		return 0;
	memcpy(pkt->data, in, len);
	return 1;
}

/* The packet is not segmented but the checksum has not been computed yet */
static int complete_csum(const struct virtio_net_hdr *hdr, uint8_t *in, int len)
{
	unsigned int start = hdr->csum_start, at = start + hdr->csum_offset;
	uint16_t initial;

	if (at + 2 > len)
		return -1;
	memcpy(&initial, in + at, 2);
	store16(in + at, 0);
	store16(in + at, ~fold(sum_bytes(in + start, len - start, initial)));
	return 0;
}

static int drop_bad(struct openconnect_info *vpninfo, const char *why,
		    const struct virtio_net_hdr *hdr, int len)
{
	vpninfo->tun_drops++;
	vpn_progress(vpninfo, PRG_DEBUG,
		     _("Dropping packet from TUN: %s (flags 0x%x, gso_type %u, csum_start %u, csum_offset %u, gso_size %u, len %d)\n"),
		     why, hdr->flags, hdr->gso_type, hdr->csum_start,
		     hdr->csum_offset, hdr->gso_size, len);
	return 0;
}

static int gso_split(struct openconnect_info *vpninfo,
		     const struct virtio_net_hdr *hdr, uint8_t *in, int len)
{
	int v6, proto, iph, thl, hdr_len, off, i, queued = 0;
	int alen, aoff, csum_off;
	unsigned int gso_size;
	uint32_t seq = 0;

	switch (hdr->gso_type & ~VIRTIO_NET_HDR_GSO_ECN) {
	case VIRTIO_NET_HDR_GSO_TCPV4:
		v6 = 0;
		proto = IPPROTO_TCP;
		break;
	case VIRTIO_NET_HDR_GSO_TCPV6:
		v6 = 1;
		proto = IPPROTO_TCP;
		break;
	case VIRTIO_NET_HDR_GSO_UDP_L4:
		v6 = len > 0 && (in[0] >> 4) == 6;
		proto = IPPROTO_UDP;
		break;
	default:
		return drop_bad(vpninfo, "unsupported GSO type", hdr, len);
	}

	iph = hdr->csum_start;
	if (iph < (v6 ? 40 : 20) || len < iph + (proto == IPPROTO_TCP ? 20 : 8) ||
	    (in[0] >> 4) != (v6 ? 6 : 4) || (!v6 && (in[0] & 0xf) * 4 != iph))
		return drop_bad(vpninfo, "invalid IP header", hdr, len);

	/* hdr->hdr_len can cover the whole first packet when the kernel is
	 * forwarding it, so derive it from the transport header instead. */
	if (proto == IPPROTO_TCP) {
		thl = (in[iph + 12] >> 4) * 4;
		csum_off = 16;
		if (thl < 20 || thl > 60)
			return drop_bad(vpninfo, "invalid TCP header length", hdr, len);
	} else {
		thl = 8;
		csum_off = 6;
	}
	hdr_len = iph + thl;
	gso_size = hdr->gso_size;
	if (len < hdr_len || !gso_size || hdr->csum_offset != csum_off ||
	    iph + csum_off + 2 > len)
		return drop_bad(vpninfo, "inconsistent GSO header", hdr, len);

	alen = v6 ? 16 : 4;
	aoff = v6 ? 8 : 12;
	if (proto == IPPROTO_TCP)
		seq = get_be32(in + iph + 4);

	for (i = 0, off = hdr_len; off < len; i++, off += gso_size) {
		int seg = len - off < gso_size ? len - off : gso_size;
		int total = hdr_len + seg, tlen = thl + seg;
		struct pkt *pkt;
		uint8_t *out;

		if (queue_segment(vpninfo, &pkt, total))
			break;
		queued++;
		out = pkt->data;

		memcpy(out, in, hdr_len);
		if (v6) {
			put_be16(out + 4, total - iph);
		} else {
			put_be16(out + 4, get_be16(in + 4) + i);
			put_be16(out + 2, total);
			store16(out + 10, 0);
			store16(out + 10, ~fold(sum_bytes(out, iph, 0)));
		}

		if (proto == IPPROTO_TCP) {
			put_be32(out + iph + 4, seq + (uint32_t)gso_size * i);
			if (off + seg < len)
				out[iph + 13] &= ~(TCP_FIN | TCP_PSH);
			if (i)
				out[iph + 13] &= ~TCP_CWR;
		} else {
			put_be16(out + iph + 4, tlen);
		}
		memcpy(out + hdr_len, in + off, seg);

		store16(out + iph + csum_off, 0);
		uint16_t csum = ~fold(sum_bytes(out + iph, tlen,
						pseudo_sum(proto, in + aoff, alen, tlen)));
		if (proto == IPPROTO_UDP && !csum)
			csum = 0xffff;
		store16(out + iph + csum_off, csum);
	}
	vpninfo->tun_gso_in++;
	vpninfo->tun_gso_out += queued;
	return queued;
}

/* Reads one packet from the TUN device and queues the resulting IP packets
 * on the outgoing queue. Returns the number of packets queued, or -1 if
 * there was nothing to read. */
int tun_offload_read(struct openconnect_info *vpninfo)
{
	uint8_t *buf = vpninfo->tun_rdbuf;
	struct virtio_net_hdr hdr;
	ssize_t n = read(vpninfo->tun_fd, buf, READ_BUF_SIZE);
	uint8_t *in = buf + VNET_HDR_LEN;
	int len;

	if (n <= VNET_HDR_LEN) {
		if (n > 0)
			vpn_progress(vpninfo, PRG_DEBUG,
				     _("Short read from TUN: %zd bytes\n"), n);
		return -1;
	}
	len = n - VNET_HDR_LEN;
	memcpy(&hdr, buf, sizeof(hdr));

	if (hdr.gso_type == VIRTIO_NET_HDR_GSO_NONE) {
		if ((hdr.flags & VIRTIO_NET_HDR_F_NEEDS_CSUM) &&
		    complete_csum(&hdr, in, len))
			return drop_bad(vpninfo, "bad checksum offset", &hdr, len);
		return queue_plain(vpninfo, in, len);
	}
	return gso_split(vpninfo, &hdr, in, len);
}

/****************************************************************************/
/* Write side: GRO coalescing */

struct gro_key {
	uint8_t addrs[32];
	uint16_t sport, dport;
	uint32_t ack;
	uint8_t v6, proto;
};

struct gro_info {
	struct gro_key key;
	uint32_t seq;
	int iph, thl, payload;
	uint8_t psh;
};

struct gro_item {
	struct pkt *head, *tail;
	struct gro_key key;
	uint32_t seq;
	int iph, thl;
	int payload;		/* total payload including merged packets */
	unsigned int gso_size;
	unsigned int nmerged;
	uint8_t candidate, closed, psh, short_tail;
};

static int gro_parse(const uint8_t *b, int len, int udp_ok, struct gro_info *gi)
{
	int v6, proto, iph, alen;

	if (len < 28)
		return 0;
	memset(gi, 0, sizeof(*gi));

	switch (b[0] >> 4) {
	case 4:
		if ((b[0] & 0xf) != 5 || get_be16(b + 2) != len ||
		    (b[6] & 0x3f) || b[7])
			return 0;
		v6 = 0;
		proto = b[9];
		iph = 20;
		alen = 4;
		break;
	case 6:
		if (get_be16(b + 4) != len - 40)
			return 0;
		v6 = 1;
		proto = b[6];
		iph = 40;
		alen = 16;
		break;
	default:
		return 0;
	}

	if (proto == IPPROTO_TCP) {
		int thl;

		if (len < iph + 20)
			return 0;
		thl = (b[iph + 12] >> 4) * 4;
		if (thl < 20 || thl > 60 || len < iph + thl)
			return 0;
		/* only ACK or PSH+ACK can be coalesced */
		if (b[iph + 13] != TCP_ACK && b[iph + 13] != (TCP_ACK | TCP_PSH))
			return 0;
		gi->thl = thl;
		gi->psh = b[iph + 13] & TCP_PSH;
		gi->seq = get_be32(b + iph + 4);
		gi->key.ack = get_be32(b + iph + 8);
	} else if (proto == IPPROTO_UDP && udp_ok) {
		if (len < iph + 8)
			return 0;
		gi->thl = 8;
	} else {
		return 0;
	}

	gi->iph = iph;
	gi->payload = len - iph - gi->thl;
	if (gi->payload < 1)
		return 0;

	memcpy(gi->key.addrs, b + (v6 ? 8 : 12), alen * 2);
	gi->key.sport = (b[iph] << 8) | b[iph + 1];
	gi->key.dport = (b[iph + 2] << 8) | b[iph + 3];
	gi->key.v6 = v6;
	gi->key.proto = proto;
	return 1;
}

static int csum_valid(const uint8_t *b, int len, int iph, int proto, int v6)
{
	int alen = v6 ? 16 : 4;
	uint64_t sum = pseudo_sum(proto, b + (v6 ? 8 : 12), alen, len - iph);

	return fold(sum_bytes(b + iph, len - iph, sum)) == 0xffff;
}

static int ip_hdrs_match(const uint8_t *a, const uint8_t *b)
{
	if ((a[0] >> 4) == 6)
		return a[0] == b[0] && (a[1] >> 4) == (b[1] >> 4) && a[7] == b[7];
	return a[1] == b[1] && (a[6] >> 5) == (b[6] >> 5) && a[8] == b[8];
}

/* Returns 1 if merged, 0 if not mergeable, -1 if the new packet has an
 * invalid checksum and must be passed on untouched. */
static int gro_merge(struct gro_item *it, struct pkt *pkt, const struct gro_info *gi)
{
	const uint8_t *h = it->head->data;
	int tcp = gi->key.proto == IPPROTO_TCP;

	if (it->closed || it->nmerged + 1 >= GRO_MAX_SEGS ||
	    it->iph + it->thl + it->payload + gi->payload > MAX_IP_PKT ||
	    it->short_tail || gi->payload > it->gso_size ||
	    !ip_hdrs_match(pkt->data, h))
		return 0;

	if (tcp) {
		if (gi->thl != it->thl || it->psh ||
		    gi->seq != it->seq + it->payload)
			return 0;
		if (gi->thl > 20 && memcmp(pkt->data + gi->iph + 20,
					   h + it->iph + 20, gi->thl - 20))
			return 0;
	}

	if (!it->nmerged &&
	    !csum_valid(h, it->head->len, it->iph, gi->key.proto, gi->key.v6)) {
		it->closed = 1;
		return 0;
	}
	if (!csum_valid(pkt->data, pkt->len, gi->iph, gi->key.proto, gi->key.v6))
		return -1;

	it->tail->next = pkt;
	it->tail = pkt;
	pkt->next = NULL;
	it->payload += gi->payload;
	it->nmerged++;
	if (gi->payload < it->gso_size)
		it->short_tail = 1;
	if (gi->psh)
		it->psh = 1;
	return 1;
}

static int write_blocked(struct openconnect_info *vpninfo)
{
	if (errno == ENOBUFS || errno == EAGAIN || errno == EWOULDBLOCK) {
		monitor_write_fd(vpninfo, tun);
		return 1;
	}
	vpn_progress(vpninfo, PRG_ERR, _("Failed to write incoming packet: %s\n"),
		     strerror(errno));
	return 0;
}

static void pkt_done(struct openconnect_info *vpninfo, struct pkt *pkt)
{
	vpninfo->stats.rx_pkts++;
	vpninfo->stats.rx_bytes += pkt->len;
	free_pkt(vpninfo, pkt);
}

/* Writes a packet unmodified. Returns 1 if the device is busy. */
static int write_plain(struct openconnect_info *vpninfo, struct pkt *pkt)
{
	struct virtio_net_hdr hdr;
	struct iovec iov[2];

	memset(&hdr, 0, sizeof(hdr));
	iov[0].iov_base = &hdr;
	iov[0].iov_len = sizeof(hdr);
	iov[1].iov_base = pkt->data;
	iov[1].iov_len = pkt->len;

	if (writev(vpninfo->tun_fd, iov, 2) < 0 && write_blocked(vpninfo))
		return 1;
	pkt_done(vpninfo, pkt);
	return 0;
}

/* Writes the coalesced packet as one GSO packet */
static int write_gro(struct openconnect_info *vpninfo, struct gro_item *it)
{
	struct virtio_net_hdr hdr;
	struct iovec iov[GRO_MAX_SEGS + 2];
	uint8_t h[MAX_HDRS];
	int tcp = it->key.proto == IPPROTO_TCP;
	int alen = it->key.v6 ? 16 : 4, hlen = it->iph + it->thl;
	int total = hlen + it->payload, n = 0;
	uint64_t psum;
	struct pkt *p;

	memcpy(h, it->head->data, hlen);
	if (it->key.v6) {
		put_be16(h + 4, total - it->iph);
	} else {
		put_be16(h + 2, total);
		store16(h + 10, 0);
		store16(h + 10, ~fold(sum_bytes(h, it->iph, 0)));
	}
	if (tcp) {
		if (it->psh)
			h[it->iph + 13] |= TCP_PSH;
	} else {
		put_be16(h + it->iph + 4, total - it->iph);
	}

	/* The kernel completes the checksum, starting from the pseudo header */
	psum = pseudo_sum(it->key.proto, h + (it->key.v6 ? 8 : 12), alen, total - it->iph);
	store16(h + it->iph + (tcp ? 16 : 6), fold(psum));

	memset(&hdr, 0, sizeof(hdr));
	hdr.flags = VIRTIO_NET_HDR_F_NEEDS_CSUM;
	hdr.gso_type = tcp ? (it->key.v6 ? VIRTIO_NET_HDR_GSO_TCPV6 : VIRTIO_NET_HDR_GSO_TCPV4)
			   : VIRTIO_NET_HDR_GSO_UDP_L4;
	hdr.hdr_len = hlen;
	hdr.gso_size = it->gso_size;
	hdr.csum_start = it->iph;
	hdr.csum_offset = tcp ? 16 : 6;

	iov[n].iov_base = &hdr;
	iov[n++].iov_len = sizeof(hdr);
	iov[n].iov_base = h;
	iov[n++].iov_len = hlen;
	for (p = it->head; p; p = p->next) {
		iov[n].iov_base = p->data + hlen;
		iov[n++].iov_len = p->len - hlen;
	}

	return writev(vpninfo->tun_fd, iov, n);
}

/* Writes one item. Returns the first packet that could not be written
 * because the device is busy, or NULL if everything was consumed. */
static struct pkt *write_item(struct openconnect_info *vpninfo, struct gro_item *it)
{
	struct pkt *p, *next;

	if (it->nmerged) {
		if (write_gro(vpninfo, it) >= 0) {
			vpninfo->tun_gro_out++;
			vpninfo->tun_gro_in += it->nmerged + 1;
			for (p = it->head; p; p = next) {
				next = p->next;
				pkt_done(vpninfo, p);
			}
			return NULL;
		}
		if (errno == ENOBUFS || errno == EAGAIN || errno == EWOULDBLOCK) {
			monitor_write_fd(vpninfo, tun);
			return it->head;
		}
		vpn_progress(vpninfo, PRG_ERR,
			     _("Failed to write coalesced packet: %s (%s%s, %u packets, gso_size %u, iph %d, thl %d, payload %d); sending them individually\n"),
			     strerror(errno), it->key.proto == IPPROTO_TCP ? "TCP" : "UDP",
			     it->key.v6 ? "v6" : "v4", it->nmerged + 1, it->gso_size,
			     it->iph, it->thl, it->payload);
		/* The kernel refused the coalesced packet. Send the originals. */
	}

	for (p = it->head; p; p = next) {
		next = p->next;
		if (write_plain(vpninfo, p)) {
			p->next = next;
			return p;
		}
	}
	return NULL;
}

static void requeue_chain(struct openconnect_info *vpninfo, struct pkt *first)
{
	struct pkt *list[GRO_BATCH], *p;
	int n = 0;

	for (p = first; p; p = p->next)
		list[n++] = p;
	while (n--)
		requeue_packet(&vpninfo->incoming_queue, list[n]);
}

/* Takes a batch of packets from the incoming queue, coalesces what can be
 * coalesced and writes them to the TUN device. Returns non-zero if the
 * device is busy, in which case the unwritten packets are put back on the
 * incoming queue. */
int tun_offload_write(struct openconnect_info *vpninfo)
{
	struct gro_item items[GRO_BATCH];
	int nitems = 0, i;
	struct pkt *blocked;

	for (i = 0; i < GRO_BATCH; i++) {
		struct pkt *pkt = dequeue_packet(&vpninfo->incoming_queue);
		struct gro_item *it;
		struct gro_info gi;
		int j, merged = 0;

		if (!pkt)
			break;
		pkt->next = NULL;

		if (gro_parse(pkt->data, pkt->len, vpninfo->tun_udp_gro, &gi)) {
			for (j = nitems - 1; j >= 0 && !merged; j--) {
				it = &items[j];
				if (!it->candidate || memcmp(&it->key, &gi.key, sizeof(gi.key)))
					continue;
				merged = gro_merge(it, pkt, &gi);
				/* Reordering UDP packets of a flow is not allowed */
				if (!merged && gi.key.proto == IPPROTO_UDP)
					break;
			}
			if (merged > 0)
				continue;
		}

		it = &items[nitems++];
		memset(it, 0, sizeof(*it));
		it->head = it->tail = pkt;
		/* merged < 0: checksum is bad, don't try to coalesce */
		if (merged == 0 && gro_parse(pkt->data, pkt->len, vpninfo->tun_udp_gro, &gi)) {
			it->candidate = 1;
			it->key = gi.key;
			it->seq = gi.seq;
			it->iph = gi.iph;
			it->thl = gi.thl;
			it->payload = gi.payload;
			it->gso_size = gi.payload;
			it->psh = gi.psh;
		}
	}

	for (i = 0; i < nitems; i++) {
		blocked = write_item(vpninfo, &items[i]);
		if (blocked) {
			int j;

			for (j = nitems - 1; j > i; j--)
				requeue_chain(vpninfo, items[j].head);
			requeue_chain(vpninfo, blocked);
			return 1;
		}
	}
	return 0;
}
