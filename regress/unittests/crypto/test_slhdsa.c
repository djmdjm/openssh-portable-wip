/*
 * Regress test for SLH-DSA-SHA2-128f
 *
 * Placed in the public domain
 */

#include "includes.h"

#include <sys/types.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "../test_helper/test_helper.h"
#include "crypto_api.h"
#include "digest.h"
#include "sshbuf.h"
#include "xmalloc.h"

/* in tests.c */
struct sshbuf *load_text_file(const char *name);
char *get_json_string(struct sshbuf *content, const char *key, int consume);

void slhdsa_tests(void);

static size_t
get_json_count(struct sshbuf *buf, const char *key)
{
	char *s;
	unsigned long long v;
	char *endp = NULL;

	s = get_json_string(buf, key, 1);
	v = strtoull(s, &endp, 10);
	ASSERT_PTR_NE(s, endp);
	ASSERT_CHAR_EQ(*endp, '\0');
	free(s);
	return (size_t)v;
}

void
slhdsa_tests(void)
{
	uint8_t pk[SLH_DSA_SHA2_128F_PUBLICKEYBYTES];
	uint8_t sk[SLH_DSA_SHA2_128F_SECRETKEYBYTES];
	uint8_t sig[SLH_DSA_SHA2_128F_SIGBYTES];
	uint8_t sig2[SLH_DSA_SHA2_128F_SIGBYTES];
	uint8_t seed[SLH_DSA_SHA2_128F_KEYPAIRSEEDBYTES];
	uint8_t rnd[SLH_DSA_SHA2_128F_SIGNSEEDBYTES];
	uint8_t expected_pk[SLH_DSA_SHA2_128F_PUBLICKEYBYTES];
	uint8_t expected_sk[SLH_DSA_SHA2_128F_SECRETKEYBYTES];
	uint8_t sig_digest[32], expected_digest[32];
	uint8_t msg_smoke[32] = "OpenSSH SLH-DSA unit smoke";
	uint8_t bad_pk[SLH_DSA_SHA2_128F_PUBLICKEYBYTES];
	struct sshbuf *json_buf, *b_sig;
	size_t i, n, msglen;
	int r;

	TEST_START("SLH-DSA SHA2-128f ACVP KATs");
	json_buf = load_text_file("slh-dsa-sha2-128f-kats.json");

	/* keyGen vectors */
	n = get_json_count(json_buf, "nkeygen");
	ASSERT_SIZE_T_GT(n, 0);
	for (i = 0; i < n; i++) {
		char *s_id, *s_skseed, *s_skprf, *s_pkseed, *s_sk, *s_pk;

		s_id = get_json_string(json_buf, "kg_tcId", 1);
		s_skseed = get_json_string(json_buf, "kg_skSeed", 1);
		s_skprf = get_json_string(json_buf, "kg_skPrf", 1);
		s_pkseed = get_json_string(json_buf, "kg_pkSeed", 1);
		s_sk = get_json_string(json_buf, "kg_sk", 1);
		s_pk = get_json_string(json_buf, "kg_pk", 1);
		test_subtest_info("keyGen tcId=%s", s_id);

		ASSERT_SIZE_T_EQ(strlen(s_skseed),
		    SLH_DSA_SHA2_128F_SIGNSEEDBYTES * 2);
		ASSERT_SIZE_T_EQ(strlen(s_skprf),
		    SLH_DSA_SHA2_128F_SIGNSEEDBYTES * 2);
		ASSERT_SIZE_T_EQ(strlen(s_pkseed),
		    SLH_DSA_SHA2_128F_SIGNSEEDBYTES * 2);
		hex2bin(seed, s_skseed, SLH_DSA_SHA2_128F_SIGNSEEDBYTES);
		hex2bin(seed + SLH_DSA_SHA2_128F_SIGNSEEDBYTES, s_skprf,
		    SLH_DSA_SHA2_128F_SIGNSEEDBYTES);
		hex2bin(seed + 2 * SLH_DSA_SHA2_128F_SIGNSEEDBYTES, s_pkseed,
		    SLH_DSA_SHA2_128F_SIGNSEEDBYTES);
		hex2bin(expected_sk, s_sk, sizeof(expected_sk));
		hex2bin(expected_pk, s_pk, sizeof(expected_pk));

		ASSERT_INT_EQ(crypto_sign_slh_dsa_sha2_128f_keypair_seeded(
		    pk, sk, seed), 0);
		ASSERT_MEM_EQ(pk, expected_pk, sizeof(pk));
		ASSERT_MEM_EQ(sk, expected_sk, sizeof(sk));

		free(s_id);
		free(s_skseed);
		free(s_skprf);
		free(s_pkseed);
		free(s_sk);
		free(s_pk);
	}

	/* sigGen vectors (pure empty context) */
	n = get_json_count(json_buf, "nsiggen");
	ASSERT_SIZE_T_GT(n, 0);
	for (i = 0; i < n; i++) {
		char *s_id, *s_sk, *s_rnd, *s_msg, *s_sha256;
		const uint8_t *seedptr = NULL;
		uint8_t *msg;

		s_id = get_json_string(json_buf, "sg_tcId", 1);
		s_sk = get_json_string(json_buf, "sg_sk", 1);
		s_rnd = get_json_string(json_buf, "sg_rnd", 1);
		s_msg = get_json_string(json_buf, "sg_msg", 1);
		s_sha256 = get_json_string(json_buf, "sg_sig_sha256", 1);
		test_subtest_info("sigGen tcId=%s", s_id);

		hex2bin(sk, s_sk, sizeof(sk));
		if (*s_rnd != '\0') {
			ASSERT_SIZE_T_EQ(strlen(s_rnd), sizeof(rnd) * 2);
			hex2bin(rnd, s_rnd, sizeof(rnd));
			seedptr = rnd;
		}
		msglen = strlen(s_msg) / 2;
		ASSERT_SIZE_T_EQ(strlen(s_msg), msglen * 2);
		msg = xmalloc(msglen > 0 ? msglen : 1);
		if (msglen > 0)
			hex2bin(msg, s_msg, msglen);
		hex2bin(expected_digest, s_sha256, sizeof(expected_digest));

		ASSERT_INT_EQ(crypto_sign_slh_dsa_sha2_128f_seeded(
		    sig, msg, msglen, sk, seedptr), 0);
		ASSERT_INT_EQ(ssh_digest_memory(SSH_DIGEST_SHA256,
		    sig, sizeof(sig), sig_digest, sizeof(sig_digest)), 0);
		ASSERT_MEM_EQ(sig_digest, expected_digest, sizeof(sig_digest));
		ASSERT_INT_EQ(crypto_sign_slh_dsa_sha2_128f_verify(
		    sig, msg, msglen,
		    sk + SLH_DSA_SHA2_128F_PUBLICKEYBYTES), 0);

		free(msg);
		free(s_id);
		free(s_sk);
		free(s_rnd);
		free(s_msg);
		free(s_sha256);
	}

	/* sigVer vectors (pure empty context) */
	n = get_json_count(json_buf, "nsigver");
	ASSERT_SIZE_T_GT(n, 0);
	for (i = 0; i < n; i++) {
		char *s_id, *s_pk, *s_msg, *s_sig_b64, *s_valid;
		uint8_t *msg;
		int want_valid;

		s_id = get_json_string(json_buf, "sv_tcId", 1);
		s_pk = get_json_string(json_buf, "sv_pk", 1);
		s_msg = get_json_string(json_buf, "sv_msg", 1);
		s_sig_b64 = get_json_string(json_buf, "sv_sig_b64", 1);
		s_valid = get_json_string(json_buf, "sv_valid", 1);
		test_subtest_info("sigVer tcId=%s", s_id);

		want_valid = (strcmp(s_valid, "true") == 0);
		if (!want_valid)
			ASSERT_STRING_EQ(s_valid, "false");
		hex2bin(pk, s_pk, sizeof(pk));
		msglen = strlen(s_msg) / 2;
		ASSERT_SIZE_T_EQ(strlen(s_msg), msglen * 2);
		msg = xmalloc(msglen > 0 ? msglen : 1);
		if (msglen > 0)
			hex2bin(msg, s_msg, msglen);
		ASSERT_PTR_NE(b_sig = sshbuf_new(), NULL);
		ASSERT_INT_EQ(sshbuf_b64tod(b_sig, s_sig_b64), 0);
		ASSERT_SIZE_T_EQ(sshbuf_len(b_sig), sizeof(sig));

		r = crypto_sign_slh_dsa_sha2_128f_verify(sshbuf_ptr(b_sig),
		    msg, msglen, pk);
		if (want_valid)
			ASSERT_INT_EQ(r, 0);
		else
			ASSERT_INT_NE(r, 0);

		sshbuf_free(b_sig);
		free(msg);
		free(s_id);
		free(s_pk);
		free(s_msg);
		free(s_sig_b64);
		free(s_valid);
	}

	sshbuf_free(json_buf);
	TEST_DONE();

	TEST_START("SLH-DSA SHA2-128f keypair and hedged signing");
	ASSERT_INT_EQ(crypto_sign_slh_dsa_sha2_128f_keypair(pk, sk), 0);
	ASSERT_MEM_EQ(sk + SLH_DSA_SHA2_128F_PUBLICKEYBYTES, pk, sizeof(pk));

	/* Default signing is hedged and non-deterministic */
	ASSERT_INT_EQ(crypto_sign_slh_dsa_sha2_128f(sig,
	    msg_smoke, sizeof(msg_smoke), sk), 0);
	ASSERT_INT_EQ(crypto_sign_slh_dsa_sha2_128f(sig2,
	    msg_smoke, sizeof(msg_smoke), sk), 0);
	ASSERT_MEM_NE(sig, sig2, sizeof(sig));
	ASSERT_INT_EQ(crypto_sign_slh_dsa_sha2_128f_verify(sig,
	    msg_smoke, sizeof(msg_smoke), pk), 0);
	ASSERT_INT_EQ(crypto_sign_slh_dsa_sha2_128f_verify(sig2,
	    msg_smoke, sizeof(msg_smoke), pk), 0);

	/* Seeded NULL is deterministic */
	ASSERT_INT_EQ(crypto_sign_slh_dsa_sha2_128f_seeded(sig,
	    msg_smoke, sizeof(msg_smoke), sk, NULL), 0);
	ASSERT_INT_EQ(crypto_sign_slh_dsa_sha2_128f_seeded(sig2,
	    msg_smoke, sizeof(msg_smoke), sk, NULL), 0);
	ASSERT_MEM_EQ(sig, sig2, sizeof(sig));
	ASSERT_INT_EQ(crypto_sign_slh_dsa_sha2_128f_verify(sig,
	    msg_smoke, sizeof(msg_smoke), pk), 0);

	/* Negative verification checks */
	sig[0] ^= 0x01;
	ASSERT_INT_NE(crypto_sign_slh_dsa_sha2_128f_verify(sig,
	    msg_smoke, sizeof(msg_smoke), pk), 0);
	sig[0] ^= 0x01;

	sig[sizeof(sig) - 1] ^= 0x80;
	ASSERT_INT_NE(crypto_sign_slh_dsa_sha2_128f_verify(sig,
	    msg_smoke, sizeof(msg_smoke), pk), 0);
	sig[sizeof(sig) - 1] ^= 0x80;

	msg_smoke[0] ^= 0x01;
	ASSERT_INT_NE(crypto_sign_slh_dsa_sha2_128f_verify(sig,
	    msg_smoke, sizeof(msg_smoke), pk), 0);
	msg_smoke[0] ^= 0x01;

	memcpy(bad_pk, pk, sizeof(bad_pk));
	bad_pk[sizeof(bad_pk) - 1] ^= 0x01;
	ASSERT_INT_NE(crypto_sign_slh_dsa_sha2_128f_verify(sig,
	    msg_smoke, sizeof(msg_smoke), bad_pk), 0);

	/* Empty message */
	ASSERT_INT_EQ(crypto_sign_slh_dsa_sha2_128f(sig, msg_smoke, 0, sk), 0);
	ASSERT_INT_EQ(crypto_sign_slh_dsa_sha2_128f_verify(sig,
	    msg_smoke, 0, pk), 0);
	TEST_DONE();
}
