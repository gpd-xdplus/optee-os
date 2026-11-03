/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Boot measurement record shared with BL31; layout must match its xd_vb.h.
 * Copyright (c) 2026 António Sarmento
 */
#ifndef XDVB_H
#define XDVB_H

#include <stdint.h>

#define PTA_XDVB_UUID { 0x57572e4f, 0x3c69, 0x4f55, \
		{ 0xbc, 0x78, 0xbf, 0x5b, 0xd6, 0x25, 0x61, 0xe9 } }
#define PTA_XDVB_CMD_GET_RECORD	0
/*
 * Out: u32 state (XDVB_SELF_SIGNED or XDVB_UNVERIFIED), u32 reason (0 when
 * verified), 32-byte verifiedBootKey (zero unless verified).
 */
#define PTA_XDVB_CMD_GET_ROT	1
#define XDVB_ROT_SIZE		40
#define XDVB_SELF_SIGNED	1	/* KeyMint VerifiedBootState values */
#define XDVB_UNVERIFIED		2

#define XDVB_MAGIC		0x42564458U
#define XDVB_VERSION		1U
#define XDVB_HDR_SIZE		256U

#define XDVB_F_IMAGE		(1U << 0)
#define XDVB_F_RAMDISK		(1U << 1)
#define XDVB_F_DTB		(1U << 2)

struct xdvb_record {
	uint32_t magic;
	uint32_t version;
	uint32_t flags;
	uint32_t image_len;
	uint64_t image_pa;
	uint64_t rd_pa;
	uint64_t rd_len;
	uint64_t dtb_pa;
	uint32_t dtb_len;
	uint32_t reserved;
	uint8_t image_sha256[32];
	uint8_t rd_sha256[32];
	uint8_t dtb_sha256[32];
};

const struct xdvb_record *xdvb_record(void);
const uint8_t *xdvb_dtb(void);

#endif /* XDVB_H */
