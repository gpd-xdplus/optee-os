global-incdirs-y += .
srcs-y += main.c
srcs-$(CFG_MTK_GCPU_HUK) += gcpu_huk.c
srcs-y += xdvb.c
srcs-$(CFG_XDVB_VERIFY) += xdvb_rsa.c
ifeq ($(CFG_XDVB_VERIFY),y)
gensrcs-y += xdvb_pub_key
produce-xdvb_pub_key = xdvb_pub_key.c
depends-xdvb_pub_key = $(CFG_XDVB_PUB_KEY) scripts/xdvb_pub_key_c.py
recipe-xdvb_pub_key = $(PYTHON3) scripts/xdvb_pub_key_c.py \
		--key $(CFG_XDVB_PUB_KEY) --out $(sub-dir-out)/xdvb_pub_key.c
cleanfiles += $(sub-dir-out)/xdvb_pub_key.c
endif
