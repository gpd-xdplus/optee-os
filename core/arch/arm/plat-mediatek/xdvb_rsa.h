/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) 2026 António Sarmento
 */
#ifndef XDVB_RSA_H
#define XDVB_RSA_H

#include <stddef.h>
#include <stdint.h>

#define XDVB_RSA_MAX_BYTES	512

/*
 * PKCS#1 v1.5 SHA-256 check of sig against digest with the public key
 * (n big-endian, nlen bytes; e). 0 when valid. Not reentrant.
 */
int xdvb_rsa_verify(const uint8_t *n, size_t nlen, uint32_t e,
		    const uint8_t *sig, size_t siglen, const uint8_t digest[32]);

#endif /* XDVB_RSA_H */
