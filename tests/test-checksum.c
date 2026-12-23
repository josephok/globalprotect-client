/*
 * Checks the checksum helpers in src/tun-offload.c against a simple
 * reference implementation (ported from wireguard-go tun/checksum_test.go).
 */

#include <config.h>

#include "../src/tun-offload.c"

#include <stdio.h>

#define MAX_LEN 9001

/* RFC 1071 reference: big-endian 16-bit words, initial value in host order */
static uint16_t checksum_ref(const uint8_t *b, size_t n, uint16_t initial)
{
	uint64_t ac = initial;

	for (; n >= 2; b += 2, n -= 2)
		ac += (b[0] << 8) | b[1];
	if (n)
		ac += b[0] << 8;
	while (ac >> 16)
		ac = (ac >> 16) + (ac & 0xffff);
	return ac;
}

static uint16_t pseudo_ref(uint8_t proto, const uint8_t *src, const uint8_t *dst,
			   int alen, uint16_t len)
{
	uint8_t tmp[2] = { 0, proto };
	uint16_t sum = checksum_ref(src, alen, 0);

	sum = checksum_ref(dst, alen, sum);
	sum = checksum_ref(tmp, 2, sum);
	tmp[0] = len >> 8;
	tmp[1] = len;
	return checksum_ref(tmp, 2, sum);
}

/* The sums are in the native domain; swap to compare with the reference */
static uint16_t to_host(uint16_t v)
{
	return ntohs(v);
}

static unsigned int seed = 1;

static void fill(uint8_t *b, size_t n)
{
	for (size_t i = 0; i < n; i++)
		b[i] = rand_r(&seed);
}

static int test_checksum(void)
{
	static uint8_t buf[MAX_LEN];
	int fail = 0;

	for (size_t len = 0; len <= MAX_LEN; len++) {
		uint16_t got, want;

		fill(buf, len);
		got = to_host(fold(sum_bytes(buf, len, htons(0x1234))));
		want = checksum_ref(buf, len, 0x1234);
		if (got != want) {
			printf("checksum len %zu: expected 0x%04x got 0x%04x\n",
			       len, want, got);
			fail = 1;
		}
	}
	return fail;
}

static int test_pseudo_header(void)
{
	static uint8_t buf[MAX_LEN];
	int fail = 0;

	for (int alen = 4; alen <= 16; alen += 12) {
		for (size_t len = 0; len <= MAX_LEN; len++) {
			uint8_t addrs[32];
			uint16_t got, want;

			fill(addrs, alen * 2);
			fill(buf, len);
			got = to_host(fold(sum_bytes(buf, len,
					pseudo_sum(IPPROTO_TCP, addrs, alen, (uint16_t)len))));
			want = checksum_ref(buf, len,
					pseudo_ref(IPPROTO_TCP, addrs, addrs + alen, alen, len));
			if (got != want) {
				printf("pseudo header alen %d len %zu: expected 0x%04x got 0x%04x\n",
				       alen, len, want, got);
				fail = 1;
			}
		}
	}
	return fail;
}

int main(void)
{
	int fail = test_checksum();

	fail |= test_pseudo_header();
	puts(fail ? "FAIL" : "OK");
	return fail;
}
