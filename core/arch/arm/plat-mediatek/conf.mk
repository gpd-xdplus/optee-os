PLATFORM_FLAVOR ?= mt8173

CFG_ARM64_core ?= y

include core/arch/arm/cpu/cortex-armv8-0.mk

$(call force,CFG_8250_UART,y)
$(call force,CFG_SECURE_TIME_SOURCE_CNTPCT,y)
$(call force,CFG_WITH_ARM_TRUSTED_FW,y)

# default DRAM base address
CFG_DRAM_BASE ?= 0x40000000

# default DRAM size 1 GiB
CFG_DRAM_SIZE ?= 0x40000000

# When need to create a virtual memory pool for mapping other
# physical address, enable the config to increase MAX_XLAT_TABLES.
CFG_MTK_RESERVED_VA ?= n

ifeq ($(PLATFORM_FLAVOR),mt8173)
# GPD XD+ (MT8176): 2 clusters of 4x A53 + 2x A72. The preloader loads the
# TEE at 4 GiB - 4 MiB, above the 2 MiB ATF log buffer (secos-reserved@ffa00000
# covers both); static shm is the mtee-window@61000000 node.
$(call force,CFG_TEE_CORE_NB_CORE,6)
$(call force,CFG_CORE_CLUSTER_SHIFT,2)
# HUK from the GCPU per-device key
CFG_MTK_GCPU_HUK ?= y
# Verified boot with a user key: CFG_MTK_VB_PUB_KEY is the RSA public key PEM
# boot manifests are signed with. Without dm-verity the verdict stays
# Unverified unless CFG_MTK_VB_REQUIRE_VERITY=n.
CFG_MTK_VB_VERIFY ?= n
CFG_MTK_VB_REQUIRE_VERITY ?= y
# The verdict runs on the temporary stack when BL31 asks for it in a fast call
CFG_STACK_TMP_EXTRA ?= 4096
CFG_TZDRAM_START ?= 0xffc00000
CFG_TZDRAM_SIZE ?= 0x00400000
CFG_SHMEM_START ?= 0x61000000
CFG_SHMEM_SIZE ?= 0x00200000
# 4 GiB of non-secure DRAM around the secure carve-out, for dynamic shm
CFG_DRAM_SIZE = 0xbfa00000
CFG_DRAM1_BASE ?= 0x100000000
CFG_DRAM1_SIZE ?= 0x40000000
CFG_CORE_LARGE_PHYS_ADDR ?= y
CFG_CORE_ARM64_PA_BITS ?= 36
endif

ifeq ($(PLATFORM_FLAVOR),mt8175)
$(call force,CFG_TEE_CORE_NB_CORE,4)
$(call force,CFG_CORE_CLUSTER_SHIFT,2)
$(call force,CFG_ARM_GICV3,y)
$(call force,CFG_GIC,y)
CFG_TZDRAM_START ?= 0x43200000
CFG_TZDRAM_SIZE ?=  0x00a00000
CFG_SHMEM_START ?= ($(CFG_TZDRAM_START) + $(CFG_TZDRAM_SIZE))
CFG_SHMEM_SIZE ?= 0x00200000
endif

ifeq ($(PLATFORM_FLAVOR),mt8516)
$(call force,CFG_TEE_CORE_NB_CORE,4)
$(call force,CFG_CORE_CLUSTER_SHIFT,2)
CFG_TZDRAM_START ?= 0x4fd00000
CFG_TZDRAM_SIZE ?=  0x00300000
CFG_SHMEM_START ?= ($(CFG_TZDRAM_START) + $(CFG_TZDRAM_SIZE))
CFG_SHMEM_SIZE ?= 0x00200000
endif

ifeq ($(PLATFORM_FLAVOR),mt8183)
$(call force,CFG_TEE_CORE_NB_CORE,8)
$(call force,CFG_CORE_CLUSTER_SHIFT,2)
$(call force,CFG_ARM_GICV3,y)
$(call force,CFG_GIC,y)
CFG_TZDRAM_START ?= 0x4fd00000
CFG_TZDRAM_SIZE ?=  0x00300000
CFG_SHMEM_START ?= ($(CFG_TZDRAM_START) + $(CFG_TZDRAM_SIZE))
CFG_SHMEM_SIZE ?= 0x00200000
endif

ifeq ($(PLATFORM_FLAVOR),mt8195)
$(call force,CFG_TEE_CORE_NB_CORE,8)
$(call force,CFG_CORE_CLUSTER_SHIFT,2)
$(call force,CFG_ARM_GICV3,y)
$(call force,CFG_GIC,y)
$(call force,CFG_CORE_ARM64_PA_BITS,36)
CFG_TZDRAM_START ?= 0x43200000
CFG_TZDRAM_SIZE ?=  0x00a00000
CFG_SHMEM_START ?= ($(CFG_TZDRAM_START) + $(CFG_TZDRAM_SIZE))
CFG_SHMEM_SIZE ?= 0x00200000
endif

ifeq ($(PLATFORM_FLAVOR),mt8188)
$(call force,CFG_TEE_CORE_NB_CORE,8)
$(call force,CFG_CORE_CLUSTER_SHIFT,2)
$(call force,CFG_ARM_GICV3,y)
$(call force,CFG_GIC,y)
$(call force,CFG_CORE_ARM64_PA_BITS,36)
CFG_TZDRAM_START ?= 0x43200000
CFG_TZDRAM_SIZE ?=  0x00a00000
CFG_SHMEM_START ?= ($(CFG_TZDRAM_START) + $(CFG_TZDRAM_SIZE))
CFG_SHMEM_SIZE ?= 0x00200000
endif

ifeq ($(PLATFORM_FLAVOR),mt7981)
$(call force,CFG_TEE_CORE_NB_CORE,2)
$(call force,CFG_CORE_CLUSTER_SHIFT,1)
$(call force,CFG_ARM_GICV3,y)
$(call force,CFG_GIC,y)
$(call force,CFG_WITH_SOFTWARE_PRNG,n)
$(call force,CFG_ARM_SMCCC_TRNG,y)
CFG_TZDRAM_START ?= 0x43021000
CFG_TZDRAM_SIZE ?=  0x04ff000
CFG_SHMEM_START ?= ($(CFG_TZDRAM_START) + $(CFG_TZDRAM_SIZE))
CFG_SHMEM_SIZE ?= 0x00200000
endif

ifeq ($(PLATFORM_FLAVOR),mt7986)
$(call force,CFG_TEE_CORE_NB_CORE,4)
$(call force,CFG_CORE_CLUSTER_SHIFT,1)
$(call force,CFG_ARM_GICV3,y)
$(call force,CFG_GIC,y)
$(call force,CFG_WITH_SOFTWARE_PRNG,n)
$(call force,CFG_ARM_SMCCC_TRNG,y)
CFG_TZDRAM_START ?= 0x43031000
CFG_TZDRAM_SIZE ?=  0x04ff000
CFG_SHMEM_START ?= ($(CFG_TZDRAM_START) + $(CFG_TZDRAM_SIZE))
CFG_SHMEM_SIZE ?= 0x00200000
endif

ifeq ($(PLATFORM_FLAVOR),mt7987)
$(call force,CFG_TEE_CORE_NB_CORE,4)
$(call force,CFG_CORE_CLUSTER_SHIFT,1)
$(call force,CFG_ARM_GICV3,y)
$(call force,CFG_GIC,y)
$(call force,CFG_WITH_SOFTWARE_PRNG,n)
$(call force,CFG_ARM_SMCCC_TRNG,y)
CFG_TZDRAM_START ?= 0x4fa01000
CFG_TZDRAM_SIZE ?=  0x04ff000
CFG_SHMEM_START ?= ($(CFG_TZDRAM_START) + $(CFG_TZDRAM_SIZE))
CFG_SHMEM_SIZE ?= 0x00200000
endif

ifeq ($(PLATFORM_FLAVOR),mt7988)
$(call force,CFG_TEE_CORE_NB_CORE,4)
$(call force,CFG_CORE_CLUSTER_SHIFT,1)
$(call force,CFG_ARM_GICV3,y)
$(call force,CFG_GIC,y)
$(call force,CFG_WITH_SOFTWARE_PRNG,n)
$(call force,CFG_ARM_SMCCC_TRNG,y)
CFG_TZDRAM_START ?= 0x43041000
CFG_TZDRAM_SIZE ?=  0x04ff000
CFG_SHMEM_START ?= ($(CFG_TZDRAM_START) + $(CFG_TZDRAM_SIZE))
CFG_SHMEM_SIZE ?= 0x00200000
endif
