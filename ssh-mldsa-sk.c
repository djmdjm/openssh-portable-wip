/* $OpenBSD$ */
/*
 * Copyright (c) 2026 Damien Miller <djm@mindrot.org>
 *
 * Permission to use, copy, modify, and distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 */

/* #define DEBUG_SK 1 */

#include "includes.h"

#ifdef USE_MLDSA

#define SSHKEY_INTERNAL
#include <sys/types.h>

#include "crypto_api.h"

#include <string.h>
#include <stdarg.h>

#include "log.h"
#include "sshbuf.h"
#include "sshkey.h"
#include "ssherr.h"
#include "digest.h"

static int
mldsa_sk_sizes(int type, size_t *pklenp, size_t *siglenp)
{
	size_t pklen, siglen;

	switch (sshkey_type_plain(type)) {
	case KEY_MLDSA44_SK:
		pklen = MLDSA44_PUBLICKEYBYTES;
		siglen = MLDSA44_SIGBYTES;
		break;
	case KEY_MLDSA65_SK:
		pklen = MLDSA65_PUBLICKEYBYTES;
		siglen = MLDSA65_SIGBYTES;
		break;
	case KEY_MLDSA87_SK:
		pklen = MLDSA87_PUBLICKEYBYTES;
		siglen = MLDSA87_SIGBYTES;
		break;
	default:
		return -1;
	}
	if (pklenp != NULL)
		*pklenp = pklen;
	if (siglenp != NULL)
		*siglenp = siglen;
	return 0;
}

static void
ssh_mldsa_sk_cleanup(struct sshkey *k)
{
	size_t pklen = 0;

	sshkey_sk_cleanup(k);
	if (mldsa_sk_sizes(k->type, &pklen, NULL) == 0)
		freezero(k->mldsa_pk, pklen);
	k->mldsa_pk = NULL;
}

static int
ssh_mldsa_sk_equal(const struct sshkey *a, const struct sshkey *b)
{
	size_t pklen = 0;

	if (!sshkey_sk_fields_equal(a, b))
		return 0;
	if (sshkey_type_plain(a->type) != sshkey_type_plain(b->type))
		return 0;
	if (mldsa_sk_sizes(a->type, &pklen, NULL) != 0)
		return 0;
	if (a->mldsa_pk == NULL || b->mldsa_pk == NULL)
		return 0;
	if (memcmp(a->mldsa_pk, b->mldsa_pk, pklen) != 0)
		return 0;
	return 1;
}

static int
ssh_mldsa_sk_serialize_pk(const struct sshkey *key, struct sshbuf *b)
{
	size_t pklen = 0;

	if (key->mldsa_pk == NULL ||
	    mldsa_sk_sizes(key->type, &pklen, NULL) != 0)
		return SSH_ERR_INVALID_ARGUMENT;
	return sshbuf_put_string(b, key->mldsa_pk, pklen);
}

static int
ssh_mldsa_sk_deserialize_pk(struct sshbuf *b, struct sshkey *key)
{
	u_char *pk = NULL;
	size_t len = 0, pklen = 0;
	int r;

	if (mldsa_sk_sizes(key->type, &pklen, NULL) != 0)
		return SSH_ERR_INVALID_ARGUMENT;
	if ((r = sshbuf_get_string(b, &pk, &len)) != 0)
		return r;
	if (len != pklen) {
		freezero(pk, len);
		return SSH_ERR_INVALID_FORMAT;
	}
	freezero(key->mldsa_pk, pklen);
	key->mldsa_pk = pk;
	return 0;
}

static int
ssh_mldsa_sk_serialize_public(const struct sshkey *key, struct sshbuf *b,
    enum sshkey_serialize_rep opts)
{
	int r;

	if ((r = ssh_mldsa_sk_serialize_pk(key, b)) != 0)
		return r;
	if ((r = sshkey_serialize_sk(key, b)) != 0)
		return r;
	return 0;
}

static int
ssh_mldsa_sk_serialize_private(const struct sshkey *key, struct sshbuf *b,
    enum sshkey_serialize_rep opts)
{
	int r;

	if (!sshkey_is_cert(key)) {
		if ((r = ssh_mldsa_sk_serialize_pk(key, b)) != 0)
			return r;
	}
	if ((r = sshkey_serialize_private_sk(key, b)) != 0)
		return r;
	return 0;
}

static int
ssh_mldsa_sk_copy_public(const struct sshkey *from, struct sshkey *to)
{
	size_t pklen = 0;
	int r;

	if (from->mldsa_pk == NULL ||
	    sshkey_type_plain(from->type) != sshkey_type_plain(to->type) ||
	    mldsa_sk_sizes(from->type, &pklen, NULL) != 0)
		return SSH_ERR_INVALID_ARGUMENT;
	if ((to->mldsa_pk = malloc(pklen)) == NULL)
		return SSH_ERR_ALLOC_FAIL;
	memcpy(to->mldsa_pk, from->mldsa_pk, pklen);
	if ((r = sshkey_copy_public_sk(from, to)) != 0)
		return r;
	return 0;
}

static int
ssh_mldsa_sk_deserialize_public(const char *ktype, struct sshbuf *b,
    struct sshkey *key)
{
	int r;

	if ((r = ssh_mldsa_sk_deserialize_pk(b, key)) != 0)
		return r;
	if ((r = sshkey_deserialize_sk(b, key)) != 0)
		return r;
	return 0;
}

static int
ssh_mldsa_sk_deserialize_private(const char *ktype, struct sshbuf *b,
    struct sshkey *key)
{
	int r;

	if (!sshkey_is_cert(key)) {
		if ((r = ssh_mldsa_sk_deserialize_pk(b, key)) != 0)
			return r;
	}
	if ((r = sshkey_private_deserialize_sk(b, key)) != 0)
		return r;
	return 0;
}

static int
ssh_mldsa_sk_verify(const struct sshkey *key,
    const u_char *sig, size_t siglen,
    const u_char *data, size_t dlen, const char *alg, u_int compat,
    struct sshkey_sig_details **detailsp)
{
	struct sshbuf *b = NULL;
	struct sshbuf *encoded = NULL;
	char *ktype = NULL;
	const u_char *sigblob;
	u_char apphash[32];
	u_char msghash[32];
	u_char sig_flags = 0;
	u_int sig_counter = 0;
	size_t len, expected_siglen = 0;
	int r = SSH_ERR_INTERNAL_ERROR;
	int ret = -1;
	struct sshkey_sig_details *details = NULL;

	if (detailsp != NULL)
		*detailsp = NULL;

	if (key == NULL ||
	    mldsa_sk_sizes(key->type, NULL, &expected_siglen) != 0 ||
	    key->mldsa_pk == NULL ||
	    key->sk_application == NULL ||
	    sig == NULL || siglen == 0)
		return SSH_ERR_INVALID_ARGUMENT;

	if ((b = sshbuf_from(sig, siglen)) == NULL)
		return SSH_ERR_ALLOC_FAIL;
	if (sshbuf_get_cstring(b, &ktype, NULL) != 0 ||
	    sshbuf_get_string_direct(b, &sigblob, &len) != 0 ||
	    sshbuf_get_u8(b, &sig_flags) != 0 ||
	    sshbuf_get_u32(b, &sig_counter) != 0) {
		r = SSH_ERR_INVALID_FORMAT;
		goto out;
	}
#ifdef DEBUG_SK
	fprintf(stderr, "%s: data (len %zu):\n", __func__, dlen);
	fprintf(stderr, "%s: sigblob (len %zu):\n", __func__, len);
	fprintf(stderr, "%s: sig_flags = 0x%02x, sig_counter = %u\n",
	    __func__, sig_flags, sig_counter);
#endif
	if (strcmp(sshkey_ssh_name_plain(key), ktype) != 0) {
		r = SSH_ERR_KEY_TYPE_MISMATCH;
		goto out;
	}
	if (sshbuf_len(b) != 0) {
		r = SSH_ERR_UNEXPECTED_TRAILING_DATA;
		goto out;
	}
	if (len != expected_siglen) {
		r = SSH_ERR_INVALID_FORMAT;
		goto out;
	}
	if (ssh_digest_memory(SSH_DIGEST_SHA256, key->sk_application,
	    strlen(key->sk_application), apphash, sizeof(apphash)) != 0 ||
	    ssh_digest_memory(SSH_DIGEST_SHA256, data, dlen,
	    msghash, sizeof(msghash)) != 0) {
		r = SSH_ERR_INVALID_ARGUMENT;
		goto out;
	}
#ifdef DEBUG_SK
	fprintf(stderr, "%s: hashed application:\n", __func__);
	sshbuf_dump_data(apphash, sizeof(apphash), stderr);
	fprintf(stderr, "%s: hashed message:\n", __func__);
	sshbuf_dump_data(msghash, sizeof(msghash), stderr);
#endif
	if ((details = calloc(1, sizeof(*details))) == NULL) {
		r = SSH_ERR_ALLOC_FAIL;
		goto out;
	}
	details->sk_counter = sig_counter;
	details->sk_flags = sig_flags;
	if ((encoded = sshbuf_new()) == NULL) {
		r = SSH_ERR_ALLOC_FAIL;
		goto out;
	}
	if (sshbuf_put(encoded, apphash, sizeof(apphash)) != 0 ||
	    sshbuf_put_u8(encoded, sig_flags) != 0 ||
	    sshbuf_put_u32(encoded, sig_counter) != 0 ||
	    sshbuf_put(encoded, msghash, sizeof(msghash)) != 0) {
		r = SSH_ERR_ALLOC_FAIL;
		goto out;
	}
#ifdef DEBUG_SK
	fprintf(stderr, "%s: signed buf:\n", __func__);
	sshbuf_dump(encoded, stderr);
#endif
	switch (sshkey_type_plain(key->type)) {
	case KEY_MLDSA44_SK:
		ret = crypto_sign_mldsa44_verify(sigblob,
		    sshbuf_ptr(encoded), sshbuf_len(encoded),
		    NULL, 0, key->mldsa_pk);
		break;
	case KEY_MLDSA65_SK:
		ret = crypto_sign_mldsa65_verify(sigblob,
		    sshbuf_ptr(encoded), sshbuf_len(encoded),
		    NULL, 0, key->mldsa_pk);
		break;
	case KEY_MLDSA87_SK:
		ret = crypto_sign_mldsa87_verify(sigblob,
		    sshbuf_ptr(encoded), sshbuf_len(encoded),
		    NULL, 0, key->mldsa_pk);
		break;
	}
	if (ret != 0) {
		debug2_f("mldsa verify failed: %d", ret);
		r = SSH_ERR_SIGNATURE_INVALID;
		goto out;
	}
	/* success */
	r = 0;
	if (detailsp != NULL) {
		*detailsp = details;
		details = NULL;
	}
 out:
	explicit_bzero(&sig_flags, sizeof(sig_flags));
	explicit_bzero(&sig_counter, sizeof(sig_counter));
	explicit_bzero(apphash, sizeof(apphash));
	explicit_bzero(msghash, sizeof(msghash));
	sshkey_sig_details_free(details);
	sshbuf_free(b);
	sshbuf_free(encoded);
	free(ktype);
	return r;
}

static const struct sshkey_impl_funcs sshkey_mldsa_sk_funcs = {
	/* .size = */		NULL,
	/* .alloc = */		NULL,
	/* .cleanup = */	ssh_mldsa_sk_cleanup,
	/* .equal = */		ssh_mldsa_sk_equal,
	/* .ssh_serialize_public = */ ssh_mldsa_sk_serialize_public,
	/* .ssh_deserialize_public = */ ssh_mldsa_sk_deserialize_public,
	/* .ssh_serialize_private = */ ssh_mldsa_sk_serialize_private,
	/* .ssh_deserialize_private = */ ssh_mldsa_sk_deserialize_private,
	/* .generate = */	NULL,
	/* .copy_public = */	ssh_mldsa_sk_copy_public,
	/* .sign = */		NULL,
	/* .verify = */		ssh_mldsa_sk_verify,
};

const struct sshkey_impl sshkey_mldsa44_sk_impl = {
	/* .name = */		"sk-mldsa44@openssh.com",
	/* .shortname = */	"MLDSA44-SK",
	/* .sigalg = */		NULL,
	/* .type = */		KEY_MLDSA44_SK,
	/* .nid = */		0,
	/* .cert = */		0,
	/* .sigonly = */	0,
	/* .keybits = */	256,
	/* .funcs = */		&sshkey_mldsa_sk_funcs,
};

const struct sshkey_impl sshkey_mldsa44_sk_cert_impl = {
	/* .name = */		"sk-mldsa44-cert-v01@openssh.com",
	/* .shortname = */	"MLDSA44-SK-CERT",
	/* .sigalg = */		NULL,
	/* .type = */		KEY_MLDSA44_SK_CERT,
	/* .nid = */		0,
	/* .cert = */		1,
	/* .sigonly = */	0,
	/* .keybits = */	256,
	/* .funcs = */		&sshkey_mldsa_sk_funcs,
};

const struct sshkey_impl sshkey_mldsa65_sk_impl = {
	/* .name = */		"sk-mldsa65@openssh.com",
	/* .shortname = */	"MLDSA65-SK",
	/* .sigalg = */		NULL,
	/* .type = */		KEY_MLDSA65_SK,
	/* .nid = */		0,
	/* .cert = */		0,
	/* .sigonly = */	0,
	/* .keybits = */	256,
	/* .funcs = */		&sshkey_mldsa_sk_funcs,
};

const struct sshkey_impl sshkey_mldsa65_sk_cert_impl = {
	/* .name = */		"sk-mldsa65-cert-v01@openssh.com",
	/* .shortname = */	"MLDSA65-SK-CERT",
	/* .sigalg = */		NULL,
	/* .type = */		KEY_MLDSA65_SK_CERT,
	/* .nid = */		0,
	/* .cert = */		1,
	/* .sigonly = */	0,
	/* .keybits = */	256,
	/* .funcs = */		&sshkey_mldsa_sk_funcs,
};

const struct sshkey_impl sshkey_mldsa87_sk_impl = {
	/* .name = */		"sk-mldsa87@openssh.com",
	/* .shortname = */	"MLDSA87-SK",
	/* .sigalg = */		NULL,
	/* .type = */		KEY_MLDSA87_SK,
	/* .nid = */		0,
	/* .cert = */		0,
	/* .sigonly = */	0,
	/* .keybits = */	256,
	/* .funcs = */		&sshkey_mldsa_sk_funcs,
};

const struct sshkey_impl sshkey_mldsa87_sk_cert_impl = {
	/* .name = */		"sk-mldsa87-cert-v01@openssh.com",
	/* .shortname = */	"MLDSA87-SK-CERT",
	/* .sigalg = */		NULL,
	/* .type = */		KEY_MLDSA87_SK_CERT,
	/* .nid = */		0,
	/* .cert = */		1,
	/* .sigonly = */	0,
	/* .keybits = */	256,
	/* .funcs = */		&sshkey_mldsa_sk_funcs,
};
#endif /* USE_MLDSA */
