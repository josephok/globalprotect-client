/*
 * Tests for the TUN GSO/GRO code in src/tun-offload.c, modelled on
 * wireguard-go tun/offload_linux_test.go. Packets are written through a
 * socketpair so the exact virtio_net_hdr + packet sent to the "TUN" can be
 * inspected.
 */

#include <fcntl.h>
#include <config.h>

#include "../src/tun-offload.c"

#include <stdio.h>
#include <stdarg.h>
#include <sys/socket.h>

static int failures;
static const char *cur;

#define CHECK(cond, ...) do {						\
	if (!(cond)) {							\
		printf("FAIL [%s] line %d: ", cur, __LINE__);		\
		printf(__VA_ARGS__);					\
		printf("\n");						\
		failures++;						\
	}								\
} while (0)

static int log_lines;

static void test_progress(void *cbdata, int level, const char *fmt, ...)
{
	log_lines++;
}

static struct openconnect_info *new_vpn(int udp_gro)
{
	struct openconnect_info *v = calloc(1, sizeof(*v));

	v->ip_info.mtu = 1400;
	v->max_qlen = 32;
	v->verbose = PRG_DEBUG;
	v->progress = test_progress;
	v->tun_udp_gro = udp_gro;
	init_pkt_queue(&v->incoming_queue);
	init_pkt_queue(&v->outgoing_queue);
	init_pkt_queue(&v->free_queue);
	return v;
}

static void free_vpn(struct openconnect_info *v)
{
	struct pkt *p;

	while ((p = dequeue_packet(&v->incoming_queue)))
		free(p);
	while ((p = dequeue_packet(&v->outgoing_queue)))
		free(p);
	while ((p = dequeue_packet(&v->free_queue)))
		free(p);
	free(v);
}

struct opts {
	int ttl_add, tos_add, ip_flags, tc_add, bad_csum, id;
};

static int make_pkt(uint8_t *b, int v6, int tcp, int src, int dst, int tcpflags,
		    int payload, uint32_t seq, const struct opts *o)
{
	static const struct opts none;
	int iph = v6 ? 40 : 20, thl = tcp ? 20 : 8, len = iph + thl + payload;
	int proto = tcp ? IPPROTO_TCP : IPPROTO_UDP;
	uint8_t *t = b + iph;
	uint64_t ps;
	uint16_t csum;

	if (!o)
		o = &none;
	memset(b, 0, len);
	if (v6) {
		b[0] = 0x60 | (o->tc_add >> 4);
		b[1] = (o->tc_add & 0xf) << 4;
		put_be16(b + 4, len - 40);
		b[6] = proto;
		b[7] = 64 + o->ttl_add;
		memcpy(b + 8, "\x20\x01\x0d\xb8", 4);
		memcpy(b + 24, "\x20\x01\x0d\xb8", 4);
		b[23] = src;
		b[39] = dst;
	} else {
		b[0] = 0x45;
		b[1] = o->tos_add;
		put_be16(b + 2, len);
		put_be16(b + 4, o->id);
		b[6] = o->ip_flags << 5;
		b[8] = 64 + o->ttl_add;
		b[9] = proto;
		memcpy(b + 12, "\xc0\x00\x02", 3);
		b[15] = src;
		memcpy(b + 16, "\xc0\x00\x02", 3);
		b[19] = dst;
		store16(b + 10, ~fold(sum_bytes(b, 20, 0)));
	}

	put_be16(t, 1);
	put_be16(t + 2, 1);
	if (tcp) {
		put_be32(t + 4, seq);
		put_be32(t + 8, 1);
		t[12] = 0x50;
		t[13] = tcpflags;
		put_be16(t + 14, 3000);
	} else {
		put_be16(t + 4, 8 + payload);
	}
	for (int i = 0; i < payload; i++)
		t[thl + i] = i * 7 + seq;

	ps = pseudo_sum(proto, b + (v6 ? 8 : 12), v6 ? 16 : 4, thl + payload);
	csum = ~fold(sum_bytes(t, thl + payload, ps));
	if (!tcp && !csum)
		csum = 0xffff;
	if (o->bad_csum)
		csum ^= 0xffff;
	store16(t + (tcp ? 16 : 6), csum);
	return len;
}

/* IP lengths and all checksums must be consistent */
static int packet_ok(const uint8_t *b, int len)
{
	int v6 = (b[0] >> 4) == 6, iph = v6 ? 40 : 20;

	if (len < iph + 8)
		return 0;
	if (v6 ? get_be16(b + 4) != len - 40 : get_be16(b + 2) != len)
		return 0;
	if (!v6 && fold(sum_bytes(b, 20, 0)) != 0xffff)
		return 0;
	return csum_valid(b, len, iph, v6 ? b[6] : b[9], v6);
}

/*** GSO (read) ***/

struct gso_case {
	const char *name;
	int v6, tcp, flags, payload, gso_size;
	int csum_offset_delta;
	int want_n;
	int want_len[4];
};

static void test_gso(void)
{
	static const struct gso_case cases[] = {
		{ "tcp4", 0, 1, TCP_ACK | TCP_PSH, 200, 100, 0, 2, { 140, 140 } },
		{ "tcp6", 1, 1, TCP_ACK | TCP_PSH, 200, 100, 0, 2, { 160, 160 } },
		{ "udp4", 0, 0, 0, 200, 100, 0, 2, { 128, 128 } },
		{ "udp6", 1, 0, 0, 200, 100, 0, 2, { 148, 148 } },
		{ "tcp4 short last segment", 0, 1, TCP_ACK | TCP_PSH | TCP_FIN, 250, 100, 0, 3, { 140, 140, 90 } },
		{ "tcp4 single segment", 0, 1, TCP_ACK, 100, 100, 0, 1, { 140 } },
		{ "udp6 short last segment", 1, 0, 0, 250, 100, 0, 3, { 148, 148, 98 } },
		{ "bad csum_offset is dropped", 0, 1, TCP_ACK, 200, 100, 1, 0, { 0 } },
	};

	for (size_t c = 0; c < sizeof(cases) / sizeof(cases[0]); c++) {
		const struct gso_case *tc = &cases[c];
		struct openconnect_info *v = new_vpn(1);
		static uint8_t buf[MAX_IP_PKT];
		static uint8_t orig[MAX_IP_PKT];
		int iph = tc->v6 ? 40 : 20, hdrs = iph + (tc->tcp ? 20 : 8);
		int len = make_pkt(buf, tc->v6, tc->tcp, 1, 2, tc->flags, tc->payload, 1, NULL);
		struct virtio_net_hdr hdr = {
			.flags = VIRTIO_NET_HDR_F_NEEDS_CSUM,
			.gso_type = tc->tcp ? (tc->v6 ? VIRTIO_NET_HDR_GSO_TCPV6 : VIRTIO_NET_HDR_GSO_TCPV4)
					    : VIRTIO_NET_HDR_GSO_UDP_L4,
			.gso_size = tc->gso_size,
			.hdr_len = hdrs,
			.csum_start = iph,
			.csum_offset = (tc->tcp ? 16 : 6) + tc->csum_offset_delta,
		};
		int n;

		cur = tc->name;
		memcpy(orig, buf, len);
		n = gso_split(v, &hdr, buf, len);
		CHECK(n == tc->want_n, "got %d packets, wanted %d", n, tc->want_n);
		CHECK(!tc->want_n == !!v->tun_drops, "drop counter %lu", v->tun_drops);
		CHECK(!memcmp(buf, orig, len), "input packet was modified");

		for (int i = 0; i < tc->want_n; i++) {
			struct pkt *p = dequeue_packet(&v->outgoing_queue);
			int seg = p ? p->len - hdrs : 0;

			if (!p) {
				CHECK(0, "missing packet %d", i);
				break;
			}
			CHECK(p->len == tc->want_len[i], "packet %d: len %d, wanted %d",
			      i, p->len, tc->want_len[i]);
			CHECK(packet_ok(p->data, p->len), "packet %d: bad lengths or checksum", i);
			CHECK(!memcmp(p->data + hdrs, orig + hdrs + i * tc->gso_size, seg),
			      "packet %d: payload mismatch", i);
			if (tc->tcp) {
				int last = i == tc->want_n - 1;
				uint8_t want_flags = last ? tc->flags : tc->flags & ~(TCP_FIN | TCP_PSH);

				CHECK(get_be32(p->data + iph + 4) == 1u + i * tc->gso_size,
				      "packet %d: seq %u", i, get_be32(p->data + iph + 4));
				CHECK(p->data[iph + 13] == want_flags,
				      "packet %d: flags 0x%x, wanted 0x%x", i,
				      p->data[iph + 13], want_flags);
			}
			if (!tc->v6)
				CHECK(get_be16(p->data + 4) == i, "packet %d: ip id %u", i,
				      get_be16(p->data + 4));
			free(p);
		}
		CHECK(!v->outgoing_queue.count, "unexpected extra packets");
		free_vpn(v);
	}
}

/* GSO_NONE with NEEDS_CSUM: the checksum has to be completed */
static void test_gso_none_csum(void)
{
	struct openconnect_info *v = new_vpn(1);
	uint8_t buf[2000], rd[2000 + 10];
	struct virtio_net_hdr hdr = {
		.flags = VIRTIO_NET_HDR_F_NEEDS_CSUM,
		.csum_start = 20,
		.csum_offset = 16,
	};
	int sp[2], len, n;
	struct pkt *p;

	cur = "gso none needs csum";
	len = make_pkt(buf, 0, 1, 1, 2, TCP_ACK, 100, 1, NULL);
	/* the kernel leaves the folded pseudo header sum in the csum field */
	store16(buf + 36, fold(pseudo_sum(IPPROTO_TCP, buf + 12, 4, len - 20)));
	memcpy(rd, &hdr, 10);
	memcpy(rd + 10, buf, len);

	socketpair(AF_UNIX, SOCK_SEQPACKET, 0, sp);
	fcntl(sp[1], F_SETFL, O_NONBLOCK);
	v->tun_fd = sp[1];
	v->tun_rdbuf = malloc(READ_BUF_SIZE);
	CHECK(write(sp[0], rd, len + 10) == len + 10, "socket write");
	n = tun_offload_read(v);
	CHECK(n == 1, "queued %d packets", n);
	p = dequeue_packet(&v->outgoing_queue);
	CHECK(p && p->len == len && packet_ok(p->data, p->len), "bad completed packet");
	free(p);
	CHECK(tun_offload_read(v) == -1, "expected nothing left to read");
	close(sp[0]);
	close(sp[1]);
	free(v->tun_rdbuf);
	free_vpn(v);
}

/*** GRO (write) ***/

#define MAXPKTS 16
#define MAXMSG 16

struct in_pkt {
	int v6, tcp, src, dst, flags, payload;
	uint32_t seq;
	struct opts o;
};

struct gro_case {
	const char *name;
	int udp_gro;
	int n_in;
	struct in_pkt in[MAXPKTS];
	int n_out;
	int want_len[MAXMSG];	/* length of each written IP packet */
};

#define T4(src, dst, fl, pl, seq, ...) { 0, 1, src, dst, fl, pl, seq, { __VA_ARGS__ } }
#define T6(src, dst, fl, pl, seq, ...) { 1, 1, src, dst, fl, pl, seq, { __VA_ARGS__ } }
#define U4(src, dst, pl, ...) { 0, 0, src, dst, 0, pl, 0, { __VA_ARGS__ } }
#define U6(src, dst, pl, ...) { 1, 0, src, dst, 0, pl, 0, { __VA_ARGS__ } }
#define A TCP_ACK
#define AP (TCP_ACK | TCP_PSH)

static const struct gro_case gro_cases[] = {
	{ "multiple protocols and flows", 1, 11, {
		T4(1, 2, A, 100, 1), U4(1, 2, 100), U4(1, 3, 100), T4(1, 2, A, 100, 101),
		T4(1, 3, A, 100, 201), T6(1, 2, A, 100, 1), T6(1, 2, A, 100, 101),
		T6(1, 3, A, 100, 201), U4(1, 2, 100), U6(1, 2, 100), U6(1, 2, 100),
	}, 7, { 240, 228, 128, 140, 260, 160, 248 } },
	{ "multiple protocols and flows no UDP GRO", 0, 11, {
		T4(1, 2, A, 100, 1), U4(1, 2, 100), U4(1, 3, 100), T4(1, 2, A, 100, 101),
		T4(1, 3, A, 100, 201), T6(1, 2, A, 100, 1), T6(1, 2, A, 100, 101),
		T6(1, 3, A, 100, 201), U4(1, 2, 100), U6(1, 2, 100), U6(1, 2, 100),
	}, 9, { 240, 128, 128, 140, 260, 160, 128, 148, 148 } },
	{ "PSH interleaved", 1, 8, {
		T4(1, 2, A, 100, 1), T4(1, 2, AP, 100, 101), T4(1, 2, A, 100, 201), T4(1, 2, A, 100, 301),
		T6(1, 2, A, 100, 1), T6(1, 2, AP, 100, 101), T6(1, 2, A, 100, 201), T6(1, 2, A, 100, 301),
	}, 4, { 240, 240, 260, 260 } },
	{ "invalid item csum", 1, 6, {
		T4(1, 2, A, 100, 1, .bad_csum = 1), T4(1, 2, A, 100, 101), T4(1, 2, A, 100, 201),
		U4(1, 2, 100, .bad_csum = 1), U4(1, 2, 100), U4(1, 2, 100),
	}, 4, { 140, 240, 128, 228 } },
	{ "invalid new packet csum", 1, 4, {
		T4(1, 2, A, 100, 1), T4(1, 2, A, 100, 101, .bad_csum = 1), T4(1, 2, A, 100, 101),
		U4(1, 2, 100),
	}, 3, { 240, 140, 128 } },
	/* wireguard-go also prepends here; we only append */
	{ "out of order", 1, 3, {
		T4(1, 2, A, 100, 101), T4(1, 2, A, 100, 1), T4(1, 2, A, 100, 201),
	}, 2, { 240, 140 } },
	{ "unequal TTL", 1, 4, {
		T4(1, 2, A, 100, 1), T4(1, 2, A, 100, 101, .ttl_add = 1),
		U4(1, 2, 100), U4(1, 2, 100, .ttl_add = 1),
	}, 4, { 140, 140, 128, 128 } },
	{ "unequal ToS", 1, 4, {
		T4(1, 2, A, 100, 1), T4(1, 2, A, 100, 101, .tos_add = 1),
		U4(1, 2, 100), U4(1, 2, 100, .tos_add = 1),
	}, 4, { 140, 140, 128, 128 } },
	{ "more fragments set", 1, 4, {
		T4(1, 2, A, 100, 1), T4(1, 2, A, 100, 101, .ip_flags = 1),
		U4(1, 2, 100), U4(1, 2, 100, .ip_flags = 1),
	}, 4, { 140, 140, 128, 128 } },
	{ "unequal DF", 1, 4, {
		T4(1, 2, A, 100, 1), T4(1, 2, A, 100, 101, .ip_flags = 2),
		U4(1, 2, 100), U4(1, 2, 100, .ip_flags = 2),
	}, 4, { 140, 140, 128, 128 } },
	{ "ipv6 unequal hop limit", 1, 4, {
		T6(1, 2, A, 100, 1), T6(1, 2, A, 100, 101, .ttl_add = 1),
		U6(1, 2, 100), U6(1, 2, 100, .ttl_add = 1),
	}, 4, { 160, 160, 148, 148 } },
	{ "ipv6 unequal traffic class", 1, 4, {
		T6(1, 2, A, 100, 1), T6(1, 2, A, 100, 101, .tc_add = 1),
		U6(1, 2, 100), U6(1, 2, 100, .tc_add = 1),
	}, 4, { 160, 160, 148, 148 } },
	{ "udp smaller packet last", 1, 2, {
		U4(1, 2, 100), U4(1, 2, 90),
	}, 1, { 218 } },
	{ "udp nothing after a smaller packet", 1, 3, {
		U4(1, 2, 100), U4(1, 2, 90), U4(1, 2, 100),
	}, 2, { 218, 128 } },
	{ "udp larger following smaller", 1, 2, {
		U4(1, 2, 100), U4(1, 2, 110),
	}, 2, { 128, 138 } },
	{ "tcp smaller packet last, nothing after", 1, 3, {
		T4(1, 2, A, 100, 1), T4(1, 2, A, 50, 101), T4(1, 2, A, 100, 151),
	}, 2, { 190, 140 } },
	{ "tcp larger following smaller", 1, 2, {
		T4(1, 2, A, 100, 1), T4(1, 2, A, 110, 101),
	}, 2, { 140, 150 } },
};

static int recv_msgs(int fd, uint8_t msgs[MAXMSG][MAX_IP_PKT + 10], int *lens)
{
	int n = 0;

	while (n < MAXMSG) {
		int r = recv(fd, msgs[n], MAX_IP_PKT + 10, MSG_DONTWAIT);

		if (r < 0)
			break;
		lens[n++] = r;
	}
	return n;
}

static void queue_in(struct openconnect_info *v, const struct in_pkt *in, uint8_t *copy, int *len)
{
	struct pkt *p = alloc_pkt(v, 2048);

	*len = make_pkt(p->data, in->v6, in->tcp, in->src, in->dst, in->flags,
			in->payload, in->seq, &in->o);
	p->len = *len;
	memcpy(copy, p->data, *len);
	queue_packet(&v->incoming_queue, p);
}

static void test_gro(void)
{
	static uint8_t msgs[MAXMSG][MAX_IP_PKT + 10];

	for (size_t c = 0; c < sizeof(gro_cases) / sizeof(gro_cases[0]); c++) {
		const struct gro_case *tc = &gro_cases[c];
		struct openconnect_info *v = new_vpn(tc->udp_gro);
		static uint8_t orig[MAXPKTS][2048];
		int olen[MAXPKTS], lens[MAXMSG], sp[2], n;

		cur = tc->name;
		socketpair(AF_UNIX, SOCK_SEQPACKET, 0, sp);
		fcntl(sp[1], F_SETFL, O_NONBLOCK);
		v->tun_fd = sp[0];
		for (int i = 0; i < tc->n_in; i++)
			queue_in(v, &tc->in[i], orig[i], &olen[i]);

		while (v->incoming_queue.count)
			CHECK(!tun_offload_write(v), "write blocked");
		n = recv_msgs(sp[1], msgs, lens);

		CHECK(n == tc->n_out, "got %d writes, wanted %d", n, tc->n_out);
		for (int i = 0; i < n && i < tc->n_out; i++) {
			struct virtio_net_hdr hdr;
			int plen = lens[i] - VNET_HDR_LEN;

			memcpy(&hdr, msgs[i], sizeof(hdr));
			CHECK(plen == tc->want_len[i], "write %d: len %d, wanted %d",
			      i, plen, tc->want_len[i]);
			if (hdr.gso_type == VIRTIO_NET_HDR_GSO_NONE) {
				CHECK(!hdr.flags && !hdr.gso_size && !hdr.csum_start,
				      "write %d: plain packet needs a zeroed virtio header", i);
			} else {
				const uint8_t *b = msgs[i] + VNET_HDR_LEN;
				int v6 = (b[0] >> 4) == 6, iph = v6 ? 40 : 20;
				int tcp = (v6 ? b[6] : b[9]) == IPPROTO_TCP;

				CHECK(hdr.flags == VIRTIO_NET_HDR_F_NEEDS_CSUM,
				      "write %d: flags 0x%x", i, hdr.flags);
				CHECK(hdr.csum_start == iph && hdr.hdr_len == iph + (tcp ? 20 : 8) &&
				      hdr.csum_offset == (tcp ? 16 : 6),
				      "write %d: bad csum/hdr_len fields", i);
				CHECK(hdr.gso_size && plen - hdr.hdr_len > hdr.gso_size,
				      "write %d: gso_size %u", i, hdr.gso_size);
				CHECK(v6 ? get_be16(b + 4) == plen - 40 : get_be16(b + 2) == plen,
				      "write %d: ip length not updated", i);
			}
		}
		CHECK(v->stats.rx_pkts == (unsigned long)tc->n_in, "rx_pkts %lu", (unsigned long)v->stats.rx_pkts);

		close(sp[0]);
		close(sp[1]);
		free_vpn(v);
	}
}

/* Everything coalesced for the kernel must split back into the original packets */
static void test_gro_gso_roundtrip(void)
{
	static uint8_t msgs[MAXMSG][MAX_IP_PKT + 10];

	for (int cfg = 0; cfg < 4; cfg++) {
		int v6 = cfg & 1, tcp = cfg >> 1;
		struct openconnect_info *v = new_vpn(1);
		static uint8_t orig[5][2048];
		int olen[5], lens[MAXMSG], sp[2], n, k = 0;
		static const int sizes[5] = { 1000, 1000, 1000, 1000, 600 };

		cur = "roundtrip";
		socketpair(AF_UNIX, SOCK_SEQPACKET, 0, sp);
		fcntl(sp[1], F_SETFL, O_NONBLOCK);
		v->tun_fd = sp[0];
		for (int i = 0; i < 5; i++) {
			struct in_pkt in = { v6, tcp, 1, 2, tcp ? (i == 4 ? AP : A) : 0,
					     sizes[i], 1 + i * 1000, { .id = 50 + i } };

			queue_in(v, &in, orig[i], &olen[i]);
		}
		while (v->incoming_queue.count)
			tun_offload_write(v);
		n = recv_msgs(sp[1], msgs, lens);
		CHECK(n == 1, "cfg %d: %d writes, wanted 1", cfg, n);

		v->tun_fd = sp[1];
		v->tun_rdbuf = malloc(READ_BUF_SIZE);
		CHECK(write(sp[0], msgs[0], lens[0]) == lens[0], "socket write");
		CHECK(tun_offload_read(v) == 5, "cfg %d: did not split into 5 packets", cfg);
		for (struct pkt *p; (p = dequeue_packet(&v->outgoing_queue)); free(p), k++) {
			CHECK(k < 5 && p->len == olen[k] && !memcmp(p->data, orig[k], olen[k]),
			      "cfg %d: segment %d differs from the original", cfg, k);
		}
		CHECK(k == 5, "cfg %d: %d segments", cfg, k);
		close(sp[0]);
		close(sp[1]);
		free(v->tun_rdbuf);
		free_vpn(v);
	}
}

/*** Candidate parsing ***/

static void test_candidates(void)
{
	static uint8_t tcp4[2048], tcp6[2048], udp4[2048], udp6[2048], tmp[2048];
	struct gro_info gi;
	int l_tcp4 = make_pkt(tcp4, 0, 1, 1, 2, A, 100, 1, NULL);
	int l_tcp6 = make_pkt(tcp6, 1, 1, 1, 2, A, 100, 1, NULL);
	int l_udp4 = make_pkt(udp4, 0, 0, 1, 2, 0, 100, 0, NULL);
	int l_udp6 = make_pkt(udp6, 1, 0, 1, 2, 0, 100, 0, NULL);

	cur = "candidates";
	CHECK(gro_parse(tcp4, l_tcp4, 1, &gi), "tcp4");
	CHECK(gro_parse(tcp6, l_tcp6, 1, &gi), "tcp6");
	CHECK(gro_parse(udp4, l_udp4, 1, &gi), "udp4");
	CHECK(!gro_parse(udp4, l_udp4, 0, &gi), "udp4 no support");
	CHECK(gro_parse(udp6, l_udp6, 1, &gi), "udp6");
	CHECK(!gro_parse(udp6, l_udp6, 0, &gi), "udp6 no support");
	CHECK(!gro_parse(udp4, 27, 1, &gi), "udp4 too short");
	CHECK(!gro_parse(udp6, 47, 1, &gi), "udp6 too short");
	CHECK(!gro_parse(tcp4, 39, 1, &gi), "tcp4 too short");
	CHECK(!gro_parse(tcp6, 59, 1, &gi), "tcp6 too short");
	CHECK(!gro_parse((uint8_t[]){ 0 }, 1, 1, &gi), "invalid IP version");

	memcpy(tmp, tcp4, l_tcp4);
	tmp[0] = 0x46;
	CHECK(!gro_parse(tmp, l_tcp4, 1, &gi), "invalid IPv4 header length");
	memcpy(tmp, tcp4, l_tcp4);
	tmp[9] = IPPROTO_GRE;
	CHECK(!gro_parse(tmp, l_tcp4, 1, &gi), "ip4 invalid protocol");
	memcpy(tmp, tcp6, l_tcp6);
	tmp[6] = IPPROTO_GRE;
	CHECK(!gro_parse(tmp, l_tcp6, 1, &gi), "ip6 invalid protocol");

	/* only ACK and ACK|PSH are candidates; no payload is not a candidate */
	for (int flags = 0; flags < 256; flags++) {
		int l = make_pkt(tmp, 0, 1, 1, 2, flags, 100, 1, NULL);

		CHECK(gro_parse(tmp, l, 1, &gi) == (flags == A || flags == AP),
		      "tcp flags 0x%x", flags);
	}
	l_tcp4 = make_pkt(tmp, 0, 1, 1, 2, A, 0, 1, NULL);
	CHECK(!gro_parse(tmp, l_tcp4, 1, &gi), "empty tcp payload");
}

int main(void)
{
	test_gso();
	test_gso_none_csum();
	test_gro();
	test_gro_gso_roundtrip();
	test_candidates();
	puts(failures ? "FAIL" : "OK");
	return failures != 0;
}
