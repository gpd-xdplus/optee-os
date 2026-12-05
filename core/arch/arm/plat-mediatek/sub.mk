global-incdirs-y += .
srcs-y += main.c
srcs-$(CFG_MTK_GCPU_HUK) += gcpu_huk.c
srcs-y += mtk_vb.c
srcs-$(CFG_MTK_VB_VERIFY) += mtk_vb_rsa.c
ifeq ($(CFG_MTK_VB_VERIFY),y)
gensrcs-y += mtk_vb_pub_key
produce-mtk_vb_pub_key = mtk_vb_pub_key.c
depends-mtk_vb_pub_key = $(CFG_MTK_VB_PUB_KEY) scripts/mtk_vb_pub_key_c.py
recipe-mtk_vb_pub_key = $(PYTHON3) scripts/mtk_vb_pub_key_c.py \
		--key $(CFG_MTK_VB_PUB_KEY) --out $(sub-dir-out)/mtk_vb_pub_key.c
cleanfiles += $(sub-dir-out)/mtk_vb_pub_key.c
endif
