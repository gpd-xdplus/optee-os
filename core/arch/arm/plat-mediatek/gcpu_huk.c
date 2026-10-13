// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026, António Sarmento
 *
 * Hardware unique key from the MT8173 GCPU's per-device key.
 *
 * The GCPU holds a per-device AES-128 key that never reads back. The HUK is
 * that key's ECB encryption of a fixed block, the sequence of the preloader's
 * mtk_gcpu_aes128_enc_ecb_by_using_per_dev_key() in mode 0: op 0x70 loads the
 * key into slot 0x30, op 0x21 encrypts slot 0x12 into slot 0x16. It is derived
 * once, at the first request (secure storage init, before the normal world
 * runs), and the slots are cleared after.
 */

#include <inttypes.h>
#include <io.h>
#include <kernel/delay.h>
#include <kernel/tee_common_otp.h>
#include <mm/core_memprot.h>
#include <string.h>
#include <trace.h>
#include <util.h>

#define GCPU_BASE		0x10210000
#define GCPU_SIZE		0x1000
#define GCPU_CTL		0x000
#define GCPU_MSC		0x004
#define GCPU_PC_CTL		0x400
#define GCPU_DONE		0x418
#define GCPU_INT_SET		0x800
#define GCPU_INT_CLR		0x804
#define GCPU_INT_EN		0x808
#define GCPU_MEM_CMD		0xc00
#define GCPU_SLOT(n)		(GCPU_MEM_CMD + (n) * 4)

#define OP_LOAD_DEV_KEY		0x70
#define OP_AES_ECB_ENC		0x21
#define SLOT_DATA		0x12
#define SLOT_OUT		0x16
#define SLOT_KEY		0x30

#define POLL_US			10000

register_phys_mem_pgdir(MEM_AREA_IO_SEC, GCPU_BASE, GCPU_SIZE);

static const uint8_t huk_in[HW_UNIQUE_KEY_LENGTH] = {
	'x', 'd', 'p', 'l', 'u', 's', '.', 'o',
	'p', 't', 'e', 'e', '.', 'h', 'u', 'k',
};
static uint8_t huk[HW_UNIQUE_KEY_LENGTH];
static bool huk_ready;

static void slot_write(vaddr_t base, int slot, const uint8_t *buf)
{
	uint32_t w = 0;
	int i = 0;

	for (i = 0; i < HW_UNIQUE_KEY_LENGTH; i += 4) {
		memcpy(&w, buf + i, 4);
		io_write32(base + GCPU_SLOT(slot) + i, w);
	}
}

static void slot_clear(vaddr_t base, int slot)
{
	int i = 0;

	for (i = 0; i < HW_UNIQUE_KEY_LENGTH; i += 4)
		io_write32(base + GCPU_SLOT(slot) + i, 0);
}

static TEE_Result exe_cmd(vaddr_t base, uint32_t op)
{
	uint64_t tmo = 0;
	uint32_t v = 0;

	io_write32(base + GCPU_INT_CLR, 3);
	io_write32(base + GCPU_INT_EN, 3);
	io_write32(base + GCPU_MEM_CMD, op);
	io_write32(base + GCPU_PC_CTL, 0);

	tmo = timeout_init_us(POLL_US);
	while (!(v = io_read32(base + GCPU_INT_SET)))
		if (timeout_elapsed(tmo))
			goto err;
	if (v & 2)
		goto err;
	tmo = timeout_init_us(POLL_US);
	while (!(io_read32(base + GCPU_DONE) & 1))
		if (timeout_elapsed(tmo))
			goto err;
	io_write32(base + GCPU_INT_CLR, 3);
	return TEE_SUCCESS;
err:
	io_write32(base + GCPU_INT_CLR, 3);
	EMSG("GCPU op %#"PRIx32" failed (%#"PRIx32")", op, v);
	return TEE_ERROR_GENERIC;
}

static TEE_Result gcpu_derive_huk(void)
{
	vaddr_t base = core_mmu_get_va(GCPU_BASE, MEM_AREA_IO_SEC, GCPU_SIZE);
	TEE_Result res = TEE_ERROR_GENERIC;
	uint32_t w = 0;
	int i = 0;

	if (!base)
		return TEE_ERROR_GENERIC;

	/* reset, as mtk_gcpu_drv_init() does */
	io_clrbits32(base + GCPU_CTL, 0xf);
	io_setbits32(base + GCPU_CTL, 0xf);
	io_clrbits32(base + GCPU_MSC, BIT(13));

	io_write32(base + GCPU_MEM_CMD + 0x4, 0x58);
	io_write32(base + GCPU_MEM_CMD + 0x8, SLOT_KEY);
	io_write32(base + GCPU_MEM_CMD + 0xc, 4);
	res = exe_cmd(base, OP_LOAD_DEV_KEY);
	if (res)
		goto out;

	slot_write(base, SLOT_DATA, huk_in);
	slot_clear(base, SLOT_OUT);
	io_write32(base + GCPU_MEM_CMD + 0x4, 0);
	io_write32(base + GCPU_MEM_CMD + 0x8, SLOT_KEY);
	io_write32(base + GCPU_MEM_CMD + 0xc, SLOT_DATA);
	io_write32(base + GCPU_MEM_CMD + 0x10, SLOT_OUT);
	res = exe_cmd(base, OP_AES_ECB_ENC);
	if (res)
		goto out;

	for (i = 0; i < HW_UNIQUE_KEY_LENGTH; i += 4) {
		w = io_read32(base + GCPU_SLOT(SLOT_OUT) + i);
		memcpy(huk + i, &w, 4);
	}
	/* an idle engine leaves the output slot as it was: all zero */
	for (i = 0, w = 0; i < HW_UNIQUE_KEY_LENGTH; i++)
		w |= huk[i];
	if (!w || !memcmp(huk, huk_in, sizeof(huk))) {
		EMSG("GCPU returned no key material");
		res = TEE_ERROR_GENERIC;
	}
out:
	slot_clear(base, SLOT_DATA);
	slot_clear(base, SLOT_OUT);
	slot_clear(base, SLOT_KEY);
	if (res)
		memset(huk, 0, sizeof(huk));
	return res;
}

TEE_Result tee_otp_get_hw_unique_key(struct tee_hw_unique_key *hwkey)
{
	TEE_Result res = TEE_SUCCESS;

	if (!huk_ready) {
		res = gcpu_derive_huk();
		if (res)
			return res;
		huk_ready = true;
	}
	memcpy(hwkey->data, huk, sizeof(hwkey->data));
	return TEE_SUCCESS;
}
