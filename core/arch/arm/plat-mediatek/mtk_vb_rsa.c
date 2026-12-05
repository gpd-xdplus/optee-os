// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 António Sarmento
 *
 * RSA PKCS#1 v1.5 SHA-256 signature check for the boot verdict, on fixed
 * buffers. BL31 asks for the verdict in a fast call, where there is no
 * thread, so the core's bignum pool (it takes a mutex) cannot be used.
 * Public data only: no constant-time requirement.
 */

#include <stdint.h>
#include <string.h>

#include "mtk_vb_rsa.h"

#define LIMBS	(MTK_VB_RSA_MAX_BYTES / 8)

typedef unsigned __int128 u128;

struct mont {
	uint64_t n[LIMBS];
	uint64_t r2[LIMBS];
	uint64_t n0inv;
	size_t nl;
};

/* Big-endian bytes into little-endian 64-bit limbs */
static void from_be(uint64_t *x, size_t nl, const uint8_t *b, size_t len)
{
	size_t i;

	memset(x, 0, nl * 8);
	for (i = 0; i < len; i++)
		x[i / 8] |= (uint64_t)b[len - 1 - i] << (8 * (i % 8));
}

static void to_be(uint8_t *b, size_t len, const uint64_t *x)
{
	size_t i;

	for (i = 0; i < len; i++)
		b[len - 1 - i] = x[i / 8] >> (8 * (i % 8));
}

/* x >= y */
static int geq(const uint64_t *x, const uint64_t *y, size_t nl)
{
	size_t i = nl;

	while (i--) {
		if (x[i] != y[i])
			return x[i] > y[i];
	}
	return 1;
}

/* x -= y, returns the borrow */
static uint64_t sub(uint64_t *x, const uint64_t *y, size_t nl)
{
	uint64_t borrow = 0;
	size_t i;

	for (i = 0; i < nl; i++) {
		u128 d = (u128)x[i] - y[i] - borrow;

		x[i] = (uint64_t)d;
		borrow = (d >> 64) ? 1 : 0;
	}
	return borrow;
}

/* r = a * b / R mod n (CIOS); r may alias neither a nor b */
static void mont_mul(const struct mont *m, uint64_t *r, const uint64_t *a,
		     const uint64_t *b)
{
	uint64_t t[LIMBS + 2] = { 0 };
	size_t i, j, nl = m->nl;

	for (i = 0; i < nl; i++) {
		uint64_t c = 0, u;
		u128 s;

		for (j = 0; j < nl; j++) {
			s = (u128)a[j] * b[i] + t[j] + c;
			t[j] = (uint64_t)s;
			c = s >> 64;
		}
		s = (u128)t[nl] + c;
		t[nl] = (uint64_t)s;
		t[nl + 1] = s >> 64;

		u = t[0] * m->n0inv;
		s = (u128)u * m->n[0] + t[0];
		c = s >> 64;
		for (j = 1; j < nl; j++) {
			s = (u128)u * m->n[j] + t[j] + c;
			t[j - 1] = (uint64_t)s;
			c = s >> 64;
		}
		s = (u128)t[nl] + c;
		t[nl - 1] = (uint64_t)s;
		t[nl] = t[nl + 1] + (uint64_t)(s >> 64);
	}
	if (t[nl] || geq(t, m->n, nl))
		sub(t, m->n, nl);
	memcpy(r, t, nl * 8);
}

static int mont_init(struct mont *m, const uint8_t *n, size_t len)
{
	uint64_t inv = 1;
	size_t i, nl = (len + 7) / 8;

	if (!len || len > MTK_VB_RSA_MAX_BYTES || !(n[len - 1] & 1))
		return -1;
	m->nl = nl;
	from_be(m->n, nl, n, len);
	/* -n^-1 mod 2^64 by Newton's iteration */
	for (i = 0; i < 6; i++)
		inv *= 2 - m->n[0] * inv;
	m->n0inv = -inv;
	/* R^2 mod n, R = 2^(64 nl): double 1 that many times, reducing */
	memset(m->r2, 0, sizeof(m->r2));
	m->r2[0] = 1;
	for (i = 0; i < 2 * 64 * nl; i++) {
		uint64_t top = m->r2[nl - 1] >> 63;
		size_t j;

		for (j = nl - 1; j > 0; j--)
			m->r2[j] = (m->r2[j] << 1) | (m->r2[j - 1] >> 63);
		m->r2[0] <<= 1;
		if (top || geq(m->r2, m->n, nl))
			sub(m->r2, m->n, nl);
	}
	return 0;
}

/* DER DigestInfo prefix for SHA-256 */
static const uint8_t sha256_prefix[19] = {
	0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01,
	0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20
};

int mtk_vb_rsa_verify(const uint8_t *n, size_t nlen, uint32_t e,
		    const uint8_t *sig, size_t siglen, const uint8_t digest[32])
{
	static struct mont m;
	static uint64_t s[LIMBS], x[LIMBS], y[LIMBS], one[LIMBS];
	static uint8_t em[MTK_VB_RSA_MAX_BYTES], want[MTK_VB_RSA_MAX_BYTES];
	size_t pad;
	int bit;

	if (siglen != nlen || nlen < 19 + 32 + 11 || mont_init(&m, n, nlen) || !e)
		return -1;
	from_be(s, m.nl, sig, siglen);
	if (geq(s, m.n, m.nl))
		return -1;
	/* x = s^e mod n, left to right, in the Montgomery domain */
	mont_mul(&m, y, s, m.r2);
	memcpy(x, y, m.nl * 8);
	for (bit = 30; bit >= 0 && !(e >> (bit + 1)); bit--)
		;
	for (; bit >= 0; bit--) {
		mont_mul(&m, s, x, x);
		if ((e >> bit) & 1)
			mont_mul(&m, x, s, y);
		else
			memcpy(x, s, m.nl * 8);
	}
	memset(one, 0, sizeof(one));
	one[0] = 1;
	mont_mul(&m, s, x, one);
	to_be(em, nlen, s);

	/* EM = 00 01 FF..FF 00 || DigestInfo || H */
	pad = nlen - 3 - sizeof(sha256_prefix) - 32;
	want[0] = 0;
	want[1] = 1;
	memset(want + 2, 0xff, pad);
	want[2 + pad] = 0;
	memcpy(want + 3 + pad, sha256_prefix, sizeof(sha256_prefix));
	memcpy(want + 3 + pad + sizeof(sha256_prefix), digest, 32);
	return memcmp(em, want, nlen) ? -1 : 0;
}
