/*
 * End-to-end test of the batched ESP UDP I/O in esp_mainloop(): one
 * openconnect_info encrypts and sends packets over a datagram socketpair,
 * another one receives, decrypts and queues them.
 */

#include <config.h>

#include "../src/esp.c"

#include <arpa/inet.h>
#include <fcntl.h>
#include <stdio.h>

static int failures, log_msgs, gro_logs, gso_logs;
static int size_mode; /* 0: varied sizes, 1: equal sizes, 2: equal sizes with an occasional short one */

#define CHECK(cond, ...) do {					\
	if (!(cond)) {						\
		failures++;					\
		printf("FAIL [%s] line %d: ", cur, __LINE__);	\
		printf(__VA_ARGS__);				\
		putchar('\n');					\
	}							\
} while (0)

static const char *cur = "";

/* Stubs for the parts of the client esp.c depends on */
int openconnect_random(void *bytes, int len)
{
	memset(bytes, 0x5a, len);
	return 0;
}
int gpst_esp_catch_probe(struct openconnect_info *v, struct pkt *p) { return 0; }
int gpst_esp_send_probes(struct openconnect_info *v) { return 0; }
int keepalive_action(struct keepalive_info *ka, int *timeout) { return KA_NONE; }
int ka_check_deadline(int *timeout, time_t now, time_t due) { return 0; }

static void progress(void *cbdata, int level, const char *fmt, ...)
{
	if (strstr(fmt, "GRO received"))
		gro_logs++;
	else if (strstr(fmt, "UDP GSO:"))
		gso_logs++;
	else if (level <= PRG_INFO)
		log_msgs++;
}

static struct openconnect_info *new_peer(int fd)
{
	struct openconnect_info *v = calloc(1, sizeof(*v));
	struct esp *e;

	init_pkt_queue(&v->incoming_queue);
	init_pkt_queue(&v->outgoing_queue);
	init_pkt_queue(&v->free_queue);
	v->max_qlen = 10;
	v->progress = progress;
	v->verbose = PRG_TRACE;
#ifdef HAVE_EPOLL
	v->epoll_fd = -1;
#endif
	v->dtls_fd = fd;
	v->dtls_state = DTLS_ESTABLISHED;
	v->esp_enc = ENC_AES_128_CBC;
	v->esp_hmac = HMAC_SHA1;
	v->hmac_out_len = 12;
	v->pkt_trailer = MAX_ESP_PAD + MAX_IV_SIZE + MAX_HMAC_SIZE;
	v->ip_info.mtu = 1400;

	/* both ends use the same key material for the A->B direction */
	e = &v->esp_in[0];
	e->spi = 0x11223344;
	memset(e->enc_key, 0x11, 16);
	memset(e->hmac_key, 0x22, 20);
	e = &v->esp_out;
	e->spi = 0x11223344;
	memset(e->enc_key, 0x11, 16);
	memset(e->hmac_key, 0x22, 20);
	memset(e->iv, 0x33, 16);
	if (init_esp_ciphers(v, &v->esp_out, &v->esp_in[0])) {
		puts("init_esp_ciphers failed");
		exit(1);
	}
	return v;
}

static void free_peer(struct openconnect_info *v)
{
	struct pkt *p;

	while ((p = dequeue_packet(&v->incoming_queue)))
		free(p);
	while ((p = dequeue_packet(&v->outgoing_queue)))
		free(p);
	while ((p = dequeue_packet(&v->free_queue)))
		free(p);
	destroy_esp_ciphers(&v->esp_out);
	destroy_esp_ciphers(&v->esp_in[0]);
	destroy_esp_ciphers(&v->esp_in[1]);
	free(v);
}

static int pkt_len(int i)
{
	if (size_mode == 1)
		return 1000;
	if (size_mode == 2)
		return i % 10 == 9 ? 300 : 1000;
	return 20 + (i * 37) % 1380;
}

static void fill_pkt(uint8_t *d, int i)
{
	int len = pkt_len(i);

	d[0] = (i & 1) ? 0x60 : 0x45;
	for (int k = 1; k < len; k++)
		d[k] = (i * 31 + k) & 0xff;
}

enum { SOCK_UNIX, UDP_PLAIN, UDP_GSO, UDP_GRO_ONLY, UDP_BOTH };

static int udp_pair(int sp[2])
{
	struct sockaddr_in a = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
	struct sockaddr_in b = a;
	socklen_t l = sizeof(a);

	sp[0] = socket(AF_INET, SOCK_DGRAM, 0);
	sp[1] = socket(AF_INET, SOCK_DGRAM, 0);
	if (bind(sp[0], (void *)&a, sizeof(a)) || bind(sp[1], (void *)&b, sizeof(b)) ||
	    getsockname(sp[0], (void *)&a, &l) || getsockname(sp[1], (void *)&b, &l) ||
	    connect(sp[0], (void *)&b, sizeof(b)) || connect(sp[1], (void *)&a, sizeof(a)))
		return -1;
	return 0;
}

static void run(const char *name, int count, int sndbuf, int mode, int sizes)
{
	int sp[2], sent_q = 0, got = 0, rounds = 0;
	struct openconnect_info *a, *b;
	struct pkt *p;

	cur = name;
	log_msgs = 0;
	size_mode = sizes;
	gro_logs = gso_logs = 0;
	if (mode == SOCK_UNIX)
		socketpair(AF_UNIX, SOCK_DGRAM, 0, sp);
	else if (udp_pair(sp)) {
		puts("UDP loopback setup failed");
		exit(1);
	}
	fcntl(sp[0], F_SETFL, O_NONBLOCK);
	fcntl(sp[1], F_SETFL, O_NONBLOCK);
	if (sndbuf)
		setsockopt(sp[0], SOL_SOCKET, SO_SNDBUF, &sndbuf, sizeof(sndbuf));
	a = new_peer(sp[0]);
	b = new_peer(sp[1]);
	if (mode >= UDP_GSO) {
		esp_udp_offload_setup(a, sp[0]);
		esp_udp_offload_setup(b, sp[1]);
		if (mode == UDP_GRO_ONLY)
			a->udp_gso = 0;
#ifdef __linux__
		if (mode == UDP_GSO) {
			int zero = 0;

			setsockopt(sp[1], SOL_UDP, UDP_GRO, &zero, sizeof(zero));
			b->udp_gro = 0;
		}
#endif
		if ((mode != UDP_GRO_ONLY && !a->udp_gso) || (mode != UDP_GSO && !b->udp_gro)) {
			printf("SKIP [%s]: UDP GSO/GRO not available\n", name);
			goto out;
		}
	}

	while (got < count && rounds++ < 100000) {
		/* keep the sender's queue topped up */
		while (sent_q < count && a->outgoing_queue.count < 50) {
			p = alloc_pkt(a, 2048);
			p->len = pkt_len(sent_q);
			fill_pkt(p->data, sent_q);
			queue_packet(&a->outgoing_queue, p);
			sent_q++;
		}
		esp_mainloop(a, &(int){1000}, 0);
		esp_mainloop(b, &(int){1000}, 1);

		while ((p = dequeue_packet(&b->incoming_queue))) {
			uint8_t want[2048];

			CHECK(p->len == pkt_len(got), "packet %d: len %d, wanted %d",
			      got, p->len, pkt_len(got));
			fill_pkt(want, got);
			CHECK(p->len == pkt_len(got) && !memcmp(p->data, want, p->len),
			      "packet %d: payload mismatch", got);
			free(p);
			got++;
		}
	}
	CHECK(got == count, "received %d of %d packets", got, count);
	CHECK(!a->esp_txq_n, "%d packets left in the send queue", a->esp_txq_n);
	CHECK(!a->outgoing_queue.count, "outgoing queue not drained");
	CHECK(!log_msgs, "%d unexpected log messages", log_msgs);
	if (mode == UDP_GSO || mode == UDP_BOTH)
		CHECK(sizes == 0 || gso_logs, "no packets were coalesced by GSO");
	if (mode >= UDP_GSO)
		printf("  %s: GSO batches %d, GRO-coalesced datagrams %d\n", name, gso_logs, gro_logs);

out:
	free_peer(a);
	free_peer(b);
	close(sp[0]);
	close(sp[1]);
}

int main(void)
{
	run("single packet", 1, 0, SOCK_UNIX, 0);
	run("less than a batch", 31, 0, SOCK_UNIX, 0);
	run("exactly a batch", 32, 0, SOCK_UNIX, 0);
	run("batch plus one", 33, 0, SOCK_UNIX, 0);
	run("many packets", 3000, 0, SOCK_UNIX, 0);
	run("small send buffer", 3000, 4096, SOCK_UNIX, 0);

	run("udp plain", 3000, 0, UDP_PLAIN, 1);
	run("udp gso, equal sizes", 3000, 0, UDP_GSO, 1);
	run("udp gso, varied sizes", 3000, 0, UDP_GSO, 0);
	run("udp gso, short tails", 3000, 0, UDP_GSO, 2);
	run("udp gro only", 3000, 0, UDP_GRO_ONLY, 1);
	run("udp gso+gro, equal sizes", 3000, 0, UDP_BOTH, 1);
	run("udp gso+gro, short tails", 3000, 0, UDP_BOTH, 2);
	run("udp gso+gro, varied sizes", 3000, 0, UDP_BOTH, 0);
	run("udp gso+gro, small send buffer", 3000, 4096, UDP_BOTH, 2);
	puts(failures ? "FAIL" : "OK");
	return failures != 0;
}
