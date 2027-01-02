/* $OpenBSD: kexmlkem768ecdh.c,v 1.4 2026/08/03 06:43:16 djm Exp $ */
/*
 * Copyright (c) 2025 Markus Friedl.  All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR ``AS IS'' AND ANY EXPRESS OR
 * IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES
 * OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED.
 * IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT,
 * INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT
 * NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
 * DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
 * THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
 * (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF
 * THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */

#include "includes.h"

#include <sys/types.h>

#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <stdbool.h>
#include <string.h>
#include <signal.h>
#include <endian.h>

#include "sshkey.h"
#include "kex.h"
#include "sshbuf.h"
#include "digest.h"
#include "ssherr.h"

#ifdef WITH_OPENSSL
#ifdef USE_MLKEM

static int
kex_kem_mlkem_ecdh_kem_type(const struct kex *kex)
{
	if (kex == NULL || kex->name == NULL)
		return 0;
	switch (kex->ec_nid) {
	case NID_X9_62_prime256v1:
		if (strcmp(kex->name, KEX_MLKEM768NISTP256_SHA256) == 0)
			return 768;
		break;
	case NID_secp384r1:
		if (strcmp(kex->name, KEX_MLKEM1024NISTP384_SHA384) == 0)
			return 1024;
		break;
	}
	return 0;
}

static size_t
mlkem_pk_len(int kem)
{
	switch (kem) {
	case 768:
		return MLKEM768_PUBLICKEYBYTES;
	case 1024:
		return MLKEM1024_PUBLICKEYBYTES;
	}
	return 0;
}

static size_t
mlkem_sk_len(int kem)
{
	switch (kem) {
	case 768:
		return MLKEM768_SECRETKEYBYTES;
	case 1024:
		return MLKEM1024_SECRETKEYBYTES;
	}
	return 0;
}

static size_t
mlkem_ct_len(int kem)
{
	switch (kem) {
	case 768:
		return MLKEM768_CIPHERTEXTBYTES;
	case 1024:
		return MLKEM1024_CIPHERTEXTBYTES;
	}
	return 0;
}

static size_t
mlkem_out_len(int kem)
{
	switch (kem) {
	case 768:
		return MLKEM768_BYTES;
	case 1024:
		return MLKEM1024_BYTES;
	}
	return 0;
}

static int
mlkem_keypair(int kem, u_char *pk, size_t pk_len, u_char *sk, size_t sk_len)
{
	if (pk_len == 0 || pk_len != mlkem_pk_len(kem) ||
	    sk_len == 0 || sk_len != mlkem_sk_len(kem))
		return SSH_ERR_INTERNAL_ERROR;
	switch (kem) {
	case 768:
		if (crypto_kem_mlkem768_keypair(pk, sk) != 0)
			return SSH_ERR_INTERNAL_ERROR;
		return 0;
	case 1024:
		if (crypto_kem_mlkem1024_keypair(pk, sk) != 0)
			return SSH_ERR_INTERNAL_ERROR;
		return 0;
	default:
		return SSH_ERR_INTERNAL_ERROR;
	}
}

static int
mlkem_enc(int kem, u_char *ct, size_t ct_len, u_char *out, size_t out_len,
    const u_char *pk, size_t pk_len)
{
	if (ct_len == 0 || ct_len != mlkem_ct_len(kem) ||
	    out_len == 0 || out_len != mlkem_out_len(kem) ||
	    pk_len == 0 || pk_len != mlkem_pk_len(kem))
		return SSH_ERR_INTERNAL_ERROR;
	switch (kem) {
	case 768:
		if (crypto_kem_mlkem768_enc(ct, out, pk) != 0)
			return SSH_ERR_INVALID_FORMAT;
		return 0;
	case 1024:
		if (crypto_kem_mlkem1024_enc(ct, out, pk) != 0)
			return SSH_ERR_INVALID_FORMAT;
		return 0;
	default:
		return SSH_ERR_INTERNAL_ERROR;
	}
}

static int
mlkem_dec(int kem, u_char *out, size_t out_len, const u_char *ct, size_t ct_len,
    const u_char *sk, size_t sk_len)
{
	if (ct_len == 0 || ct_len != mlkem_ct_len(kem) ||
	    out_len == 0 || out_len != mlkem_out_len(kem) ||
	    sk_len == 0 || sk_len != mlkem_sk_len(kem))
		return SSH_ERR_INTERNAL_ERROR;
	switch (kem) {
	case 768:
		if (crypto_kem_mlkem768_dec(out, ct, sk) != 0)
			return SSH_ERR_INTERNAL_ERROR;
		return 0;
	case 1024:
		if (crypto_kem_mlkem1024_dec(out, ct, sk) != 0)
			return SSH_ERR_INTERNAL_ERROR;
		return 0;
	default:
		return SSH_ERR_INTERNAL_ERROR;
	}
}

int
kex_kem_mlkem_ecdh_keypair(struct kex *kex)
{
	struct sshbuf *buf = NULL;
	struct sshbuf *ec_blob = NULL;
	EC_KEY *client_key = NULL;
	const EC_GROUP *group;
	const EC_POINT *public_key;
	u_char *cp = NULL, *kem_key = NULL;
	size_t pk_len = 0, sk_len = 0;
	int kem_type, r = SSH_ERR_INTERNAL_ERROR;

	freezero(kex->kem_client_key, kex->kem_client_key_len);
	kex->kem_client_key = NULL;
	kex->kem_client_key_len = 0;

	if ((kem_type = kex_kem_mlkem_ecdh_kem_type(kex)) == 0 ||
	    (pk_len = mlkem_pk_len(kem_type)) == 0 ||
	    (sk_len = mlkem_sk_len(kem_type)) == 0)
		goto out;
	if ((buf = sshbuf_new()) == NULL ||
	    (kem_key = calloc(1, sk_len)) == NULL) {
		r = SSH_ERR_ALLOC_FAIL;
		goto out;
	}
	if ((r = sshbuf_reserve(buf, pk_len, &cp)) != 0)
		goto out;
	if ((r = mlkem_keypair(kem_type, cp, pk_len, kem_key, sk_len)) != 0)
		goto out;
#ifdef DEBUG_KEXECDH
	dump_digest("client public key mlkem:", cp, pk_len);
#endif
	if ((client_key = EC_KEY_new_by_curve_name(kex->ec_nid)) == NULL) {
		r = SSH_ERR_ALLOC_FAIL;
		goto out;
	}
	if (EC_KEY_generate_key(client_key) != 1) {
		r = SSH_ERR_LIBCRYPTO_ERROR;
		goto out;
	}
	group = EC_KEY_get0_group(client_key);
	public_key = EC_KEY_get0_public_key(client_key);

	if ((ec_blob = sshbuf_new()) == NULL) {
		r = SSH_ERR_ALLOC_FAIL;
		goto out;
	}
	if ((r = sshbuf_put_ec(ec_blob, public_key, group)) != 0 ||
	    (r = sshbuf_get_u32(ec_blob, NULL)) != 0 ||
	    (r = sshbuf_putb(buf, ec_blob)) != 0)
		goto out;
#ifdef DEBUG_KEXECDH
	fputs("client private key EC:\n", stderr);
	sshkey_dump_ec_key(client_key);
#endif
	/* success */
	r = 0;
	kex->ec_client_key = client_key;
	kex->ec_group = group;
	client_key = NULL;	/* owned by the kex */
	kex->client_pub = buf;
	buf = NULL;
	kex->kem_client_key = kem_key;
	kex->kem_client_key_len = sk_len;
	kem_key = NULL;
 out:
	freezero(kem_key, sk_len);
	sshbuf_free(buf);
	sshbuf_free(ec_blob);
	EC_KEY_free(client_key);
	return r;
}

int
kex_kem_mlkem_ecdh_enc(struct kex *kex,
   const struct sshbuf *client_blob, struct sshbuf **server_blobp,
   struct sshbuf **shared_secretp)
{
	const EC_GROUP *group;
	const EC_POINT *pub_key;
	EC_KEY *server_key = NULL;
	struct sshbuf *ec_pub = NULL;
	struct sshbuf *ec_blob = NULL;
	struct sshbuf *ec_shared = NULL;
	struct sshbuf *server_blob = NULL;
	struct sshbuf *buf = NULL;
	const u_char *client_pub;
	u_char hash[SSH_DIGEST_MAX_LENGTH];
	u_char *ct = NULL;
	u_char *shared_secret = NULL;
	size_t pk_len = 0, ct_len = 0, out_len = 0;
	int kem_type, r = SSH_ERR_INTERNAL_ERROR;

	*server_blobp = NULL;
	*shared_secretp = NULL;

	if ((kem_type = kex_kem_mlkem_ecdh_kem_type(kex)) == 0 ||
	    (pk_len = mlkem_pk_len(kem_type)) == 0 ||
	    (ct_len = mlkem_ct_len(kem_type)) == 0 ||
	    (out_len = mlkem_out_len(kem_type)) == 0)
		goto out;

	if ((ct = calloc(1, ct_len)) == NULL ||
	    (shared_secret = calloc(1, out_len)) == NULL) {
		r = SSH_ERR_ALLOC_FAIL;
		goto out;
	}

	/* client_blob contains both KEM and ECDH client pubkeys */
	if (sshbuf_len(client_blob) <= pk_len) {
		r = SSH_ERR_SIGNATURE_INVALID;
		goto out;
	}
	client_pub = sshbuf_ptr(client_blob);
#ifdef DEBUG_KEXECDH
	dump_digest("client public key mlkem:", client_pub, pk_len);
#endif

	/* allocate buffer for concatenation of KEM key and ECDH shared key */
	/* the buffer will be hashed and the result is the shared secret */
	if ((buf = sshbuf_new()) == NULL) {
		r = SSH_ERR_ALLOC_FAIL;
		goto out;
	}
	/* allocate space for encrypted KEM key and ECDH pub key */
	if ((server_blob = sshbuf_new()) == NULL) {
		r = SSH_ERR_ALLOC_FAIL;
		goto out;
	}
	/* generate and encrypt KEM key with client key */
	if ((r = mlkem_enc(kem_type, ct, ct_len, shared_secret, out_len,
	    client_pub, pk_len)) != 0)
		goto out;

	if ((r = sshbuf_put(buf, shared_secret, out_len)) != 0 ||
	    (r = sshbuf_put(server_blob, ct, ct_len)) != 0)
		goto out;

	client_pub += pk_len;
	if ((ec_pub = sshbuf_from(client_pub,
	    sshbuf_len(client_blob) - pk_len)) == NULL) {
		r = SSH_ERR_ALLOC_FAIL;
		goto out;
	}
	/* generate ECDH key pair */
	if ((server_key = EC_KEY_new_by_curve_name(kex->ec_nid)) == NULL) {
		r = SSH_ERR_ALLOC_FAIL;
		goto out;
	}
	if (EC_KEY_generate_key(server_key) != 1) {
		r = SSH_ERR_LIBCRYPTO_ERROR;
		goto out;
	}
	group = EC_KEY_get0_group(server_key);
#ifdef DEBUG_KEXECDH
	fputs("server private key EC:\n", stderr);
	sshkey_dump_ec_key(server_key);
#endif
	/* store server pubkey after ciphertext */
	pub_key = EC_KEY_get0_public_key(server_key);
	if ((ec_blob = sshbuf_new()) == NULL) {
		r = SSH_ERR_ALLOC_FAIL;
		goto out;
	}
	if ((r = sshbuf_put_ec(ec_blob, pub_key, group)) != 0 ||
	    (r = sshbuf_get_u32(ec_blob, NULL)) != 0 ||
	    (r = sshbuf_putb(server_blob, ec_blob)) != 0)
		goto out;

	/* append ECDH shared key */
	if ((r = kex_ecdh_dec_key_group(kex, ec_pub, server_key, group,
	    1, &ec_shared)) != 0 ||
	    (r = sshbuf_putb(buf, ec_shared)) != 0)
		goto out;

	if ((r = ssh_digest_buffer(kex->hash_alg, buf, hash, sizeof(hash))) != 0)
		goto out;
#ifdef DEBUG_KEXECDH
	dump_digest("server cipher text:", ct, ct_len);
	dump_digest("server kem key:", shared_secret, out_len);
	dump_digest("concatenation of KEM key and ECDH shared key:",
	    sshbuf_ptr(buf), sshbuf_len(buf));
#endif
	/* string-encoded hash is resulting shared secret */
	sshbuf_reset(buf);
	if ((r = sshbuf_put_string(buf, hash,
	    ssh_digest_bytes(kex->hash_alg))) != 0)
		goto out;
#ifdef DEBUG_KEXECDH
	dump_digest("encoded shared secret:", sshbuf_ptr(buf), sshbuf_len(buf));
#endif
	/* success */
	r = 0;
	*server_blobp = server_blob;
	*shared_secretp = buf;
	server_blob = NULL;
	buf = NULL;
 out:
	explicit_bzero(hash, sizeof(hash));
	freezero(shared_secret, out_len);
	freezero(ct, ct_len);
	EC_KEY_free(server_key);
	sshbuf_free(ec_pub);
	sshbuf_free(ec_blob);
	sshbuf_free(ec_shared);
	sshbuf_free(server_blob);
	sshbuf_free(buf);
	return r;
}

int
kex_kem_mlkem_ecdh_dec(struct kex *kex,
    const struct sshbuf *server_blob, struct sshbuf **shared_secretp)
{
	struct sshbuf *buf = NULL;
	struct sshbuf *ec_pub = NULL;
	struct sshbuf *ec_shared = NULL;
	u_char *shared_secret = NULL;
	const u_char *ciphertext, *server_pub;
	u_char hash[SSH_DIGEST_MAX_LENGTH];
	size_t sk_len = 0, ct_len = 0, out_len = 0;
	int kem_type, r = SSH_ERR_INTERNAL_ERROR;

	*shared_secretp = NULL;

	if ((kem_type = kex_kem_mlkem_ecdh_kem_type(kex)) == 0 ||
	    (ct_len = mlkem_ct_len(kem_type)) == 0 ||
	    (out_len = mlkem_out_len(kem_type)) == 0 ||
	    (sk_len = mlkem_sk_len(kem_type)) == 0)
		goto out;

	if (kex->kem_client_key == NULL ||
	    kex->kem_client_key_len != sk_len) {
		r = SSH_ERR_INTERNAL_ERROR;
		goto out;
	}

	if (sshbuf_len(server_blob) <= ct_len) {
		r = SSH_ERR_SIGNATURE_INVALID;
		goto out;
	}
	ciphertext = sshbuf_ptr(server_blob);
	server_pub = ciphertext + ct_len;
#ifdef DEBUG_KEXECDH
	dump_digest("server cipher text (dec):", ciphertext, ct_len);
#endif
	/* hash concatenation of KEM key and ECDH shared key */
	if ((buf = sshbuf_new()) == NULL) {
		r = SSH_ERR_ALLOC_FAIL;
		goto out;
	}
	if ((shared_secret = calloc(1, out_len)) == NULL) {
		r = SSH_ERR_ALLOC_FAIL;
		goto out;
	}
	if ((r = mlkem_dec(kem_type, shared_secret, out_len,
	    ciphertext, ct_len, kex->kem_client_key, sk_len)) != 0)
		goto out;

	if ((r = sshbuf_put(buf, shared_secret, out_len)) != 0)
		goto out;
	if ((ec_pub = sshbuf_from(server_pub,
	    sshbuf_len(server_blob) - ct_len)) == NULL) {
		r = SSH_ERR_ALLOC_FAIL;
		goto out;
	}
	if ((r = kex_ecdh_dec_key_group(kex, ec_pub, kex->ec_client_key,
	    kex->ec_group, 1, &ec_shared)) != 0 ||
	    (r = sshbuf_putb(buf, ec_shared)) != 0)
		goto out;
	if ((r = ssh_digest_buffer(kex->hash_alg, buf,
	    hash, sizeof(hash))) != 0)
		goto out;
#ifdef DEBUG_KEXECDH
	dump_digest("client kem key:", shared_secret, out_len);
	dump_digest("concatenation of KEM key and ECDH shared key:",
	    sshbuf_ptr(buf), sshbuf_len(buf));
#endif
	sshbuf_reset(buf);
	if ((r = sshbuf_put_string(buf, hash,
	    ssh_digest_bytes(kex->hash_alg))) != 0)
		goto out;
#ifdef DEBUG_KEXECDH
	dump_digest("encoded shared secret:", sshbuf_ptr(buf), sshbuf_len(buf));
#endif
	/* success */
	r = 0;
	*shared_secretp = buf;
	buf = NULL;
 out:
	explicit_bzero(hash, sizeof(hash));
	freezero(shared_secret, out_len);
	EC_KEY_free(kex->ec_client_key);
	kex->ec_client_key = NULL;
	freezero(kex->kem_client_key, kex->kem_client_key_len);
	kex->kem_client_key = NULL;
	kex->kem_client_key_len = 0;
	sshbuf_free(ec_pub);
	sshbuf_free(ec_shared);
	sshbuf_free(buf);
	return r;
}
#else /* USE_MLKEM */
int
kex_kem_mlkem_ecdh_keypair(struct kex *kex)
{
	return SSH_ERR_SIGN_ALG_UNSUPPORTED;
}

int
kex_kem_mlkem_ecdh_enc(struct kex *kex,
    const struct sshbuf *client_blob, struct sshbuf **server_blobp,
    struct sshbuf **shared_secretp)
{
	return SSH_ERR_SIGN_ALG_UNSUPPORTED;
}

int
kex_kem_mlkem_ecdh_dec(struct kex *kex,
    const struct sshbuf *server_blob, struct sshbuf **shared_secretp)
{
	return SSH_ERR_SIGN_ALG_UNSUPPORTED;
}
#endif /* USE_MLKEM */
#endif	/* WITH_OPENSSL */
