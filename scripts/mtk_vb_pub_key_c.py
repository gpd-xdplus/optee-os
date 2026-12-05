#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 António Sarmento
#
# Embeds the verified-boot RSA public key in the core: modulus and exponent
# for the manifest check, and the SHA-256 of the key's AVB public-key blob,
# which key attestation reports as verifiedBootKey.
import argparse
import hashlib
import struct

from cryptography.hazmat.primitives import serialization


def load(path):
	data = open(path, 'rb').read()
	try:
		return serialization.load_pem_public_key(data)
	except ValueError:
		return serialization.load_pem_private_key(data, None).public_key()


def avb_blob(pub):
	"""The key as avbtool extract_public_key writes it."""
	n = pub.public_numbers().n
	bits = pub.key_size
	n0inv = (1 << 32) - pow(n, -1, 1 << 32)
	rr = pow(2, bits * 2, n)
	return (struct.pack('!II', bits, n0inv) + n.to_bytes(bits // 8, 'big') +
		rr.to_bytes(bits // 8, 'big'))


def carray(name, data):
	rows = ['\t' + ' '.join('0x%02x,' % b for b in data[i:i + 12])
		for i in range(0, len(data), 12)]
	return 'const uint8_t %s[] = {\n%s\n};\n' % (name, '\n'.join(rows))


def main():
	ap = argparse.ArgumentParser()
	ap.add_argument('--key', required=True)
	ap.add_argument('--out', required=True)
	a = ap.parse_args()
	pub = load(a.key)
	nums = pub.public_numbers()
	mod = nums.n.to_bytes(pub.key_size // 8, 'big')
	with open(a.out, 'w') as f:
		f.write('#include <stddef.h>\n#include <stdint.h>\n\n')
		f.write('const uint32_t mtk_vb_pub_key_exponent = %d;\n' % nums.e)
		f.write(carray('mtk_vb_pub_key_modulus', mod))
		f.write('const size_t mtk_vb_pub_key_modulus_size = sizeof(mtk_vb_pub_key_modulus);\n')
		f.write(carray('mtk_vb_avb_key_digest', hashlib.sha256(avb_blob(pub)).digest()))


if __name__ == '__main__':
	main()
