/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Boot measurement record shared with BL31; layout must match its mtk_vb.h.
 * Copyright (c) 2026 António Sarmento
 */
#ifndef MTK_VB_H
#define MTK_VB_H

#include <stdint.h>

#define PTA_MTK_VB_UUID { 0x57572e4f, 0x3c69, 0x4f55, \
		{ 0xbc, 0x78, 0xbf, 0x5b, 0xd6, 0x25, 0x61, 0xe9 } }
#define PTA_MTK_VB_CMD_GET_RECORD	0
/*
 * Out: u32 state (MTK_VB_SELF_SIGNED or MTK_VB_UNVERIFIED), u32 reason (0 when
 * verified), 32-byte verifiedBootKey (zero unless verified).
 */
#define PTA_MTK_VB_CMD_GET_ROT	1
#define MTK_VB_ROT_SIZE		40
#define MTK_VB_SELF_SIGNED	1	/* KeyMint VerifiedBootState values */
#define MTK_VB_UNVERIFIED		2

#define MTK_VB_MAGIC		0x42564458U
#define MTK_VB_VERSION		1U
#define MTK_VB_HDR_SIZE		256U

#define MTK_VB_F_IMAGE		(1U << 0)
#define MTK_VB_F_RAMDISK		(1U << 1)
#define MTK_VB_F_DTB		(1U << 2)

struct mtk_vb_record {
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

const struct mtk_vb_record *mtk_vb_record(void);
const uint8_t *mtk_vb_dtb(void);

#endif /* MTK_VB_H */
