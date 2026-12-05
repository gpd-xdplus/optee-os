// SPDX-License-Identifier: BSD-2-Clause
/*
 * Boot measurement for verified boot with a user key.
 * Copyright (c) 2026 António Sarmento
 *
 * BL31 hashes the kernel, ramdisk and DTB at LK's kernel-boot call and
 * writes the record into a buffer registered here at init. The verdict
 * compares that record with the signed /xdplus-vb manifest in the DTB copy:
 * kernel and ramdisk hashes, the canonical DTB hash (a tree walk skipping
 * what LK rewrites), and bootargs = LK tokens + the signed cmdline.
 */

#include <crypto/crypto.h>
#include <initcall.h>
#include <kernel/pseudo_ta.h>
#include <kernel/spinlock.h>
#include <libfdt.h>
#include <tee_api_defines.h>
#include <utee_defines.h>
#include <util.h>
#include <kernel/thread_arch.h>
#include <mm/core_memprot.h>
#include <string.h>
#include <trace.h>
#include <sm/optee_smc.h>
#include <tee/entry_fast.h>
#include <mtk_vb.h>

#include "mtk_vb_rsa.h"

#define MTK_SIP_VB_REGISTER	0xC2000310
#define MTK_VB_BUF_SIZE		0x21000

static uint8_t mtk_vb_buf[MTK_VB_BUF_SIZE] __aligned(4096);

static TEE_Result mtk_vb_register(void)
{
	struct thread_smc_args a = {
		.a0 = MTK_SIP_VB_REGISTER,
		.a1 = virt_to_phys(mtk_vb_buf),
		.a2 = sizeof(mtk_vb_buf),
	};

	thread_smccc(&a);
	if (a.a0)
		EMSG("boot measurement buffer refused: %#"PRIx64, (uint64_t)a.a0);
	return TEE_SUCCESS;
}
service_init(mtk_vb_register);

const struct mtk_vb_record *mtk_vb_record(void)
{
	const struct mtk_vb_record *r = (const void *)mtk_vb_buf;

	if (r->magic != MTK_VB_MAGIC || r->version != MTK_VB_VERSION)
		return NULL;
	return r;
}

const uint8_t *mtk_vb_dtb(void)
{
	return mtk_vb_buf + MTK_VB_HDR_SIZE;
}

static TEE_Result get_record(uint32_t types, TEE_Param p[TEE_NUM_PARAMS])
{
	if (types != TEE_PARAM_TYPES(TEE_PARAM_TYPE_MEMREF_OUTPUT,
				     TEE_PARAM_TYPE_NONE, TEE_PARAM_TYPE_NONE,
				     TEE_PARAM_TYPE_NONE))
		return TEE_ERROR_BAD_PARAMETERS;
	if (p[0].memref.size < sizeof(struct mtk_vb_record)) {
		p[0].memref.size = sizeof(struct mtk_vb_record);
		return TEE_ERROR_SHORT_BUFFER;
	}
	memcpy(p[0].memref.buffer, mtk_vb_buf, sizeof(struct mtk_vb_record));
	p[0].memref.size = sizeof(struct mtk_vb_record);
	return TEE_SUCCESS;
}

#ifdef CFG_MTK_VB_VERIFY
extern const uint32_t mtk_vb_pub_key_exponent;
extern const uint8_t mtk_vb_pub_key_modulus[];
extern const size_t mtk_vb_pub_key_modulus_size;
extern const uint8_t mtk_vb_avb_key_digest[];

#define MANIFEST_NODE	"/xdplus-vb"
#define MSG_TAG		"XDVB-MANIFEST-1"	/* hashed with its NUL */
#define PATH_MAX_LEN	256

/* Nodes LK rewrites or adds, and the manifest itself */
static const char *const excl_nodes[] = {
	"/chosen", MANIFEST_NODE, "/reserved-memory/fb-reserved-memory",
	"/reserved-memory/secos-reserved-memory",
};

/* LK's own bootargs tokens; all but console= may appear once */
static const char *const lk_tokens[] = {
	"console=", "root=/dev/ram", "androidboot.hardware=",
	"androidboot.verifiedbootstate=", "androidboot.selinux=",
	"printk.disable_uart=", "bootprof.pl_t=", "bootprof.lk_t=",
	"boot_reason=", "androidboot.serialno=", "androidboot.bootreason=",
};

static uint32_t rot_state;	/* 0 = not evaluated yet */
static uint32_t rot_reason;
static unsigned int verdict_lock = SPINLOCK_UNLOCK;

static bool node_excluded(const char *path)
{
	size_t i, n;

	if (!strcmp(path, "/memory") || !strncmp(path, "/memory@", 8))
		return true;
	for (i = 0; i < ARRAY_SIZE(excl_nodes); i++) {
		n = strlen(excl_nodes[i]);
		if (!strncmp(path, excl_nodes[i], n) &&
		    (path[n] == '\0' || path[n] == '/'))
			return true;
	}
	return false;
}

static uint32_t be32(const uint8_t *p)
{
	return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
	       ((uint32_t)p[2] << 8) | p[3];
}

/* Must match the signing tool's dtb_canonical(). */
static TEE_Result dtb_canonical(const uint8_t *fdt, uint32_t size,
				uint8_t out[32])
{
	uint32_t off = fdt_off_dt_struct(fdt), strs = fdt_off_dt_strings(fdt);
	uint32_t ssz = fdt_size_dt_strings(fdt);
	size_t plen[32] = { 0 };
	char path[PATH_MAX_LEN] = "";
	unsigned int depth = 0;
	void *ctx = NULL;
	TEE_Result res;

	if (off >= size || strs >= size || ssz > size - strs)
		return TEE_ERROR_BAD_FORMAT;
	res = crypto_hash_alloc_ctx(&ctx, TEE_ALG_SHA256);
	if (!res)
		res = crypto_hash_init(ctx);
	while (!res) {
		uint32_t tok;

		if (off > size - 4) {
			res = TEE_ERROR_BAD_FORMAT;
			break;
		}
		tok = be32(fdt + off);
		off += 4;
		if (tok == FDT_BEGIN_NODE) {
			const char *name = (const char *)fdt + off;
			size_t n = strnlen(name, size - off), cur;

			if (off + n >= size || depth >= ARRAY_SIZE(plen)) {
				res = TEE_ERROR_BAD_FORMAT;
				break;
			}
			cur = depth ? plen[depth - 1] : 0;
			if (depth == 0) {
				path[0] = '/';
				path[1] = '\0';
				plen[0] = 1;
			} else {
				size_t sep = (cur > 1) ? 1 : 0;

				if (cur + sep + n + 1 > sizeof(path)) {
					res = TEE_ERROR_BAD_FORMAT;
					break;
				}
				if (sep)
					path[cur] = '/';
				memcpy(path + cur + sep, name, n);
				path[cur + sep + n] = '\0';
				plen[depth] = cur + sep + n;
			}
			depth++;
			off = (off + n + 4) & ~3U;
			if (!node_excluded(path)) {
				res = crypto_hash_update(ctx, (const uint8_t *)"N", 1);
				if (!res)
					res = crypto_hash_update(ctx, (const uint8_t *)path,
								 strlen(path) + 1);
			}
		} else if (tok == FDT_END_NODE) {
			if (!depth) {
				res = TEE_ERROR_BAD_FORMAT;
				break;
			}
			depth--;
			if (depth)
				path[plen[depth - 1]] = '\0';
		} else if (tok == FDT_PROP) {
			uint32_t len, nameoff;
			const char *pn;
			uint8_t lbe[4];

			if (off > size - 8) {
				res = TEE_ERROR_BAD_FORMAT;
				break;
			}
			len = be32(fdt + off);
			nameoff = be32(fdt + off + 4);
			off += 8;
			if (len > size - off || nameoff >= ssz) {
				res = TEE_ERROR_BAD_FORMAT;
				break;
			}
			pn = (const char *)fdt + strs + nameoff;
			if (strnlen(pn, ssz - nameoff) == ssz - nameoff) {
				res = TEE_ERROR_BAD_FORMAT;
				break;
			}
			if (!node_excluded(path) &&
			    !(!strcmp(path, "/") && !strcmp(pn, "model"))) {
				lbe[0] = len >> 24;
				lbe[1] = len >> 16;
				lbe[2] = len >> 8;
				lbe[3] = len;
				res = crypto_hash_update(ctx, (const uint8_t *)"P", 1);
				if (!res)
					res = crypto_hash_update(ctx, (const uint8_t *)pn,
								 strlen(pn) + 1);
				if (!res)
					res = crypto_hash_update(ctx, lbe, 4);
				if (!res)
					res = crypto_hash_update(ctx, fdt + off, len);
			}
			off += (len + 3) & ~3U;
		} else if (tok == FDT_END) {
			res = crypto_hash_final(ctx, out, 32);
			break;
		} else if (tok != FDT_NOP) {
			res = TEE_ERROR_BAD_FORMAT;
		}
	}
	crypto_hash_free_ctx(ctx);
	return res;
}

static bool lk_token(const char *t, size_t n, uint32_t *seen)
{
	size_t i, k;

	for (i = 0; i < ARRAY_SIZE(lk_tokens); i++) {
		k = strlen(lk_tokens[i]);
		if (n < k || memcmp(t, lk_tokens[i], k))
			continue;
		if (lk_tokens[i][k - 1] != '=' && n != k)
			continue;
		if (i && (*seen & BIT(i)))
			return false;
		*seen |= BIT(i);
		return true;
	}
	return false;
}

/* bootargs = LK tokens, the signed cmdline exactly once, LK tokens */
static bool bootargs_ok(const char *args, size_t alen, const char *signed_cl)
{
	size_t sl = strlen(signed_cl), i = 0, at = alen;
	uint32_t seen = 0;

	if (!sl || sl > alen)
		return false;
	for (i = 0; i + sl <= alen; i++) {
		if ((i == 0 || args[i - 1] == ' ') &&
		    (i + sl == alen || args[i + sl] == ' ') &&
		    !memcmp(args + i, signed_cl, sl)) {
			if (at != alen)
				return false;
			at = i;
		}
	}
	if (at == alen)
		return false;
	for (i = 0; i < alen;) {
		size_t n = 0;

		if (args[i] == ' ') {
			i++;
			continue;
		}
		if (i == at) {
			i += sl;
			continue;
		}
		while (i + n < alen && args[i + n] != ' ')
			n++;
		if (!lk_token(args + i, n, &seen))
			return false;
		i += n;
	}
	return true;
}

static TEE_Result sha256(const uint8_t *a, size_t al, const uint8_t *b,
			 size_t bl, uint8_t out[32])
{
	void *ctx = NULL;
	TEE_Result res = crypto_hash_alloc_ctx(&ctx, TEE_ALG_SHA256);

	if (!res)
		res = crypto_hash_init(ctx);
	if (!res)
		res = crypto_hash_update(ctx, a, al);
	if (!res && bl)
		res = crypto_hash_update(ctx, b, bl);
	if (!res)
		res = crypto_hash_final(ctx, out, 32);
	crypto_hash_free_ctx(ctx);
	return res;
}

/* Own RSA code: the verdict also runs in a fast call, with no thread */
static bool check_signature(const uint8_t *digest, const uint8_t *sig,
			    size_t sig_len)
{
	return !mtk_vb_rsa_verify(mtk_vb_pub_key_modulus, mtk_vb_pub_key_modulus_size,
				mtk_vb_pub_key_exponent, sig, sig_len, digest);
}

/* fs_mgr's DT boot config: device_state "locked" plus the vbmeta it chains */
static bool verity_locked(const uint8_t *fdt)
{
	static const char locked[] = "locked";
	const char *st;
	int node, len;

	node = fdt_path_offset(fdt, "/firmware/android");
	if (node < 0)
		return false;
	st = fdt_getprop(fdt, node, "vbmeta.device_state", &len);
	if (!st || len != sizeof(locked) || memcmp(st, locked, len))
		return false;
	node = fdt_path_offset(fdt, "/firmware/android/vbmeta");
	return node >= 0 && fdt_getprop(fdt, node, "image", &len) && len > 0;
}

/* Reason codes: which check failed first; 0 when verified */
static uint32_t evaluate(void)
{
	const struct mtk_vb_record *r = mtk_vb_record();
	const uint8_t *fdt = mtk_vb_dtb();
	const uint8_t *img, *rd, *dtbh, *sig;
	const char *cl, *args;
	uint8_t canon[32], clh[32], msg[sizeof(MSG_TAG) + 4 * 32], dg[32];
	int node, chosen, l_img, l_rd, l_dtb, l_sig, l_cl, l_args;
	uint32_t want = MTK_VB_F_IMAGE | MTK_VB_F_RAMDISK | MTK_VB_F_DTB;

	if (!r)
		return 1;
	if ((r->flags & want) != want)
		return 2;
	if (fdt_check_header(fdt) || fdt_totalsize(fdt) != r->dtb_len)
		return 3;
	node = fdt_path_offset(fdt, MANIFEST_NODE);
	if (node < 0)
		return 4;
	img = fdt_getprop(fdt, node, "image-sha256", &l_img);
	rd = fdt_getprop(fdt, node, "ramdisk-sha256", &l_rd);
	dtbh = fdt_getprop(fdt, node, "dtb-sha256", &l_dtb);
	sig = fdt_getprop(fdt, node, "signature", &l_sig);
	cl = fdt_getprop(fdt, node, "cmdline", &l_cl);
	if (!img || !rd || !dtbh || !sig || !cl || l_img != 32 ||
	    l_rd != 32 || l_dtb != 32 || l_cl < 1 || cl[l_cl - 1] != '\0' ||
	    (size_t)l_sig != mtk_vb_pub_key_modulus_size)
		return 5;
	if (memcmp(img, r->image_sha256, 32))
		return 6;
	if (memcmp(rd, r->rd_sha256, 32))
		return 7;
	if (dtb_canonical(fdt, r->dtb_len, canon) || memcmp(canon, dtbh, 32))
		return 8;
	chosen = fdt_path_offset(fdt, "/chosen");
	args = chosen < 0 ? NULL : fdt_getprop(fdt, chosen, "bootargs", &l_args);
	if (!args || l_args < 1 || args[l_args - 1] != '\0' ||
	    !bootargs_ok(args, strlen(args), cl))
		return 9;
	if (sha256((const uint8_t *)cl, strlen(cl), NULL, 0, clh))
		return 10;
	memcpy(msg, MSG_TAG, sizeof(MSG_TAG));
	memcpy(msg + sizeof(MSG_TAG), img, 32);
	memcpy(msg + sizeof(MSG_TAG) + 32, rd, 32);
	memcpy(msg + sizeof(MSG_TAG) + 64, dtbh, 32);
	memcpy(msg + sizeof(MSG_TAG) + 96, clh, 32);
	if (sha256(msg, sizeof(msg), NULL, 0, dg))
		return 10;
	if (!check_signature(dg, sig, l_sig))
		return 11;
	/* Signed, but without a locked vbmeta in the DTB dm-verity is off */
	if (IS_ENABLED(CFG_MTK_VB_REQUIRE_VERITY) && !verity_locked(fdt))
		return 12;
	return 0;
}

/* Evaluated once, after BL31 has written the record; 1 before that */
static uint32_t mtk_vb_verdict(void)
{
	uint32_t ex = cpu_spin_lock_xsave(&verdict_lock);
	uint32_t r = 1;

	if (!rot_state && mtk_vb_record()) {
		rot_reason = evaluate();
		rot_state = rot_reason ? MTK_VB_UNVERIFIED : MTK_VB_SELF_SIGNED;
		if (rot_reason)
			IMSG("boot not verified, reason %"PRIu32, rot_reason);
	}
	if (rot_state)
		r = rot_reason;
	cpu_spin_unlock_xrestore(&verdict_lock, ex);
	return r;
}

/*
 * BL31 asks for the verdict in a fast call at LK's kernel-boot call, and
 * refuses the jump unless it is 0, or 12 when built to allow that.
 */
#define MTK_VB_SMC_VERDICT	OPTEE_SMC_FAST_CALL_VAL(0x5844)

void tee_entry_fast(struct thread_smc_args *args)
{
	if (args->a0 == MTK_VB_SMC_VERDICT) {
		args->a0 = mtk_vb_verdict();
		return;
	}
	__tee_entry_fast(args);
}

static TEE_Result get_rot(uint32_t types, TEE_Param p[TEE_NUM_PARAMS])
{
	uint32_t reason, state;
	uint8_t *o;

	if (types != TEE_PARAM_TYPES(TEE_PARAM_TYPE_MEMREF_OUTPUT,
				     TEE_PARAM_TYPE_NONE, TEE_PARAM_TYPE_NONE,
				     TEE_PARAM_TYPE_NONE))
		return TEE_ERROR_BAD_PARAMETERS;
	if (p[0].memref.size < MTK_VB_ROT_SIZE) {
		p[0].memref.size = MTK_VB_ROT_SIZE;
		return TEE_ERROR_SHORT_BUFFER;
	}
	reason = mtk_vb_verdict();
	state = reason ? MTK_VB_UNVERIFIED : MTK_VB_SELF_SIGNED;
	o = p[0].memref.buffer;
	memset(o, 0, MTK_VB_ROT_SIZE);
	memcpy(o, &state, 4);
	memcpy(o + 4, &reason, 4);
	if (state == MTK_VB_SELF_SIGNED)
		memcpy(o + 8, mtk_vb_avb_key_digest, 32);
	p[0].memref.size = MTK_VB_ROT_SIZE;
	return TEE_SUCCESS;
}
#endif

static TEE_Result invoke_command(void *session __unused, uint32_t cmd,
				 uint32_t types, TEE_Param p[TEE_NUM_PARAMS])
{
	switch (cmd) {
	case PTA_MTK_VB_CMD_GET_RECORD:
		return get_record(types, p);
#ifdef CFG_MTK_VB_VERIFY
	case PTA_MTK_VB_CMD_GET_ROT:
		return get_rot(types, p);
#endif
	default:
		return TEE_ERROR_NOT_IMPLEMENTED;
	}
}

pseudo_ta_register(.uuid = PTA_MTK_VB_UUID, .name = "mtk_vb.pta",
		   .flags = PTA_DEFAULT_FLAGS | TA_FLAG_CONCURRENT,
		   .invoke_command_entry_point = invoke_command);
