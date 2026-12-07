/* test_composite.c
 *
 * Copyright (C) 2006-2026 wolfSSL Inc.
 *
 * This file is part of wolfSSL.
 *
 * wolfSSL is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 3 of the License, or
 * (at your option) any later version.
 *
 * wolfSSL is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA 02110-1335, USA
 */

#define USE_CERT_BUFFERS_3072
#define USE_CERT_BUFFERS_4096

#include <tests/unit.h>
#include <tests/utils.h>

#include <wolfssl/wolfcrypt/types.h>
#include <wolfssl/wolfcrypt/wc_composite.h>
#include <wolfssl/wolfcrypt/asn_public.h>
#include <wolfssl/wolfcrypt/asn.h>
#include <wolfssl/internal.h>
#include <wolfssl/ocsp.h>
#ifdef OPENSSL_EXTRA
    #include <wolfssl/openssl/pem.h>
#endif
#include <tests/api/api.h>
#include <tests/api/test_composite.h>
#include <tests/api/test_composite_vectors.h>

#ifdef WOLFSSL_HAVE_COMPOSITE_SIG

#define TEST_COMP_BUF_SZ    6144
#define TEST_COMP_OID_SZ    8

/* Init without a type, so a decoder sets it. */
static wc_CompositeKey* test_comp_new_untyped(void)
{
    wc_CompositeKey* key = (wc_CompositeKey*)XMALLOC(sizeof(*key), NULL,
        DYNAMIC_TYPE_TMP_BUFFER);

    if ((key != NULL) && (wc_CompositeKey_Init(key, NULL, INVALID_DEVID) !=
            0)) {
        XFREE(key, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        key = NULL;
    }
    return key;
}

/* Allocate a key of the given type, or NULL. */
static wc_CompositeKey* test_comp_new(int type)
{
    wc_CompositeKey* key = test_comp_new_untyped();

    if ((key != NULL) && (wc_CompositeKey_SetType(key, type) != 0)) {
        wc_CompositeKey_Free(key);
        XFREE(key, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        key = NULL;
    }
    return key;
}

static void test_comp_delete(wc_CompositeKey* key)
{
    wc_CompositeKey_Free(key);
    XFREE(key, NULL, DYNAMIC_TYPE_TMP_BUFFER);
}

/* SW async pends in wolfCrypt; otherwise a crypto callback pends and is
 * re-invoked, as builds without a polled async backend do. */
#if defined(WOLFSSL_ASYNC_CRYPT) && defined(WC_COMPOSITE_SIGN) && \
    defined(WC_COMPOSITE_VERIFY) && \
    defined(WC_COMPOSITE_HAVE_MLDSA65_ECDSA_P256_SHA512) && \
    !defined(HAVE_INTEL_QA) && !defined(HAVE_CAVIUM) && \
    (defined(WOLFSSL_ASYNC_CRYPT_SW) || defined(WOLF_CRYPTO_CB))
    #define TEST_COMP_ASYNC
    #ifndef WOLFSSL_ASYNC_CRYPT_SW
        #define TEST_COMP_ASYNC_CB
        #define TEST_COMP_DEVID 0x434F4D50
    #endif

typedef struct test_comp_pend {
    unsigned long job;  /* fingerprint of the pending request */
    int busy;
    int pended;         /* WC_PENDING_E results */
    int changed;        /* re-invocations that did not repeat the request */
    int keygen;         /* also pend EC keygen */
} test_comp_pend;

#ifdef TEST_COMP_ASYNC_CB
/* Pend each ECDSA and RSA request once, and EC keygen when asked. */
static int test_comp_pend_cb(int devId, wc_CryptoInfo* info, void* ctx)
{
    test_comp_pend* p = (test_comp_pend*)ctx;
    const byte* b = (const byte*)info;
    unsigned long h = 5381;
    size_t i;

    (void)devId;
    if (info->algo_type != WC_ALGO_TYPE_PK) {
        return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
    }
    if ((info->pk.type != WC_PK_TYPE_ECDSA_SIGN) &&
            (info->pk.type != WC_PK_TYPE_ECDSA_VERIFY) &&
            (info->pk.type != WC_PK_TYPE_RSA) &&
            ((info->pk.type != WC_PK_TYPE_EC_KEYGEN) || !p->keygen)) {
        return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
    }
    for (i = 0; i < sizeof(*info); i++) {
        h = h * 33 + b[i];
    }
    if (!p->busy) {
        p->busy = 1;
        p->job = h;
        p->pended++;
        return WC_PENDING_E;
    }
    if (p->job != h) {
        p->changed++;
    }
    p->busy = 0;
    return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
}
#endif

static int test_comp_async_open(int* devId, int idx, test_comp_pend* pend)
{
    XMEMSET(pend, 0, sizeof(*pend));
#ifdef TEST_COMP_ASYNC_CB
    *devId = TEST_COMP_DEVID + idx;
    return wc_CryptoCb_RegisterDevice(*devId, test_comp_pend_cb, pend);
#else
    (void)idx;
    return (wolfAsync_DevOpen(devId) < 0) ? -1 : 0;
#endif
}

static void test_comp_async_close(int* devId)
{
#ifdef TEST_COMP_ASYNC_CB
    wc_CryptoCb_UnRegisterDevice(*devId);
    *devId = INVALID_DEVID;
#else
    wolfAsync_DevClose(devId);
#endif
}

/* Finish a pending component so the next call resumes it. */
static int test_comp_async_wait(wc_CompositeKey* key, int ret)
{
#ifdef TEST_COMP_ASYNC_CB
    (void)key;
    if (ret == WC_NO_ERR_TRACE(WC_PENDING_E)) {
        ret = 0;
    }
#else
    ret = wc_AsyncWait(ret, wc_CompositeKey_GetAsyncDev(key),
        WC_ASYNC_FLAG_CALL_AGAIN);
#endif
    return ret;
}

static int test_comp_async_sign(wc_CompositeKey* key, byte* sig,
    word32* sigSz, const byte* msg, word32 msgSz, WC_RNG* rng)
{
    int ret;
    int i = 0;

    do {
        ret = wc_CompositeKey_Sign(key, NULL, 0, sig, sigSz, msg, msgSz, rng);
        if ((ret == WC_NO_ERR_TRACE(WC_PENDING_E)) &&
                (test_comp_async_wait(key, ret) != 0)) {
            break;
        }
    } while ((ret == WC_NO_ERR_TRACE(WC_PENDING_E)) && (++i < 10));
    return ret;
}

static int test_comp_async_verify(wc_CompositeKey* key, const byte* sig,
    word32 sigSz, const byte* msg, word32 msgSz, int* res)
{
    int ret;
    int i = 0;

    do {
        ret = wc_CompositeKey_Verify(key, sig, sigSz, NULL, 0, msg, msgSz,
            res);
        if ((ret == WC_NO_ERR_TRACE(WC_PENDING_E)) &&
                (test_comp_async_wait(key, ret) != 0)) {
            break;
        }
    } while ((ret == WC_NO_ERR_TRACE(WC_PENDING_E)) && (++i < 10));
    return ret;
}
#endif

#if defined(WC_COMPOSITE_HAVE_MLDSA44_ED25519_SHA512) || \
    defined(WC_COMPOSITE_HAVE_MLDSA65_RSA3072_PSS_SHA512) || \
    defined(WC_COMPOSITE_HAVE_MLDSA65_ECDSA_P256_SHA512)
    #define TEST_COMP_KAT_ROWS
#endif
#if defined(WC_COMPOSITE_SIGN) && defined(WC_COMPOSITE_VERIFY) && \
    defined(WOLFSSL_CERT_GEN) && defined(WOLFSSL_CERT_EXT) && \
    defined(WOLFSSL_ASN_TEMPLATE) && !defined(NO_CERTS) && \
    !defined(WOLFCRYPT_ONLY)
    #define TEST_COMP_CERTGEN
    #ifdef HAVE_CRL
        #define TEST_COMP_CERTGEN_CRL
    #endif
#endif
#if defined(WC_COMPOSITE_SIGN) && defined(WC_COMPOSITE_VERIFY)
static int test_comp_is_rsa(int type)
{
    wc_CompositeInfo info;

    return (wc_CompositeTypeGetInfo(type, &info) == 0) &&
        ((info.secondAlgo == WC_COMPOSITE_ALGO_RSA_PSS) ||
         (info.secondAlgo == WC_COMPOSITE_ALGO_RSA_PKCS15));
}
#endif

#endif /* WOLFSSL_HAVE_COMPOSITE_SIG */

#if defined(WOLFSSL_HAVE_COMPOSITE_SIG) && defined(WC_COMPOSITE_SIGN) && \
    defined(WC_COMPOSITE_VERIFY)

/* RSA test key of the size the composite needs, or NULL for other types. */
static const byte* test_comp_rsa_der(int type, word32* sz)
{
    wc_CompositeInfo info;
    const byte* der = NULL;

    if (test_comp_is_rsa(type) &&
            (wc_CompositeTypeGetInfo(type, &info) == 0)) {
        switch (info.secondParam) {
            case 2048:
                der = client_key_der_2048;
                *sz = (word32)sizeof_client_key_der_2048;
                break;
        #ifdef HAVE_PKCS8
            case 3072:
                der = client_key_der_3072;
                *sz = (word32)sizeof_client_key_der_3072;
                break;
            case 4096:
                der = client_key_der_4096;
                *sz = (word32)sizeof_client_key_der_4096;
                break;
        #endif
            default:
                break;
        }
    }
    return der;
}

/* RSA rows need a stored test key or RSA key generation. */
static int test_comp_can_make(int type)
{
    word32 sz = 0;

#ifdef WOLFSSL_KEY_GEN
    (void)type;
    (void)sz;
    return 1;
#else
    return !test_comp_is_rsa(type) || (test_comp_rsa_der(type, &sz) != NULL);
#endif
}

/* A rejection leaves res 0 and returns 0 or a component's own error. */
static int test_comp_rejected(int ret, int res)
{
    return (res == 0) && (ret <= 0) && (ret != WC_NO_ERR_TRACE(MEMORY_E));
}

/* RSA rows load a test key with a random ML-DSA seed; others generate. */
static int test_comp_make(wc_CompositeKey* key, int type, WC_RNG* rng)
{
    byte priv[WC_COMPOSITE_MAX_PRIV_SZ];
    const byte* der;
    word32 derSz = 0;
    word32 idx = 0;
    int ret;

    (void)idx;
    der = test_comp_rsa_der(type, &derSz);
    if (der == NULL) {
        return wc_CompositeKey_MakeKey(key, rng);
    }
    ret = wc_RNG_GenerateBlock(rng, priv, MLDSA_SEED_SZ);
    if (ret == 0) {
        XMEMCPY(priv + MLDSA_SEED_SZ, der, derSz);
    #ifdef HAVE_PKCS8
        /* The 3072 and 4096-bit test keys are PKCS #8. */
        ret = wc_GetPkcs8TraditionalOffset(priv + MLDSA_SEED_SZ,
            &idx, derSz);
        if (ret > 0) {
            XMEMMOVE(priv + MLDSA_SEED_SZ,
                priv + MLDSA_SEED_SZ + idx, (word32)ret);
            derSz = (word32)ret;
        }
    #endif
        ret = wc_CompositeKey_ImportPrivate(key, priv,
            MLDSA_SEED_SZ + derSz);
    }
    return ret;
}
#endif

#if defined(TEST_COMP_KAT_ROWS) && defined(WC_COMPOSITE_VERIFY)
static int test_comp_kat_row(int type, const byte* pk, word32 pkSz,
    const byte* sk, word32 skSz, const byte* s, word32 sSz, const byte* sCtx,
    word32 sCtxSz)
{
    EXPECT_DECLS;
    wc_CompositeKey* key = NULL;
#ifdef WC_COMPOSITE_SIGN
    byte* buf = NULL;
    word32 bufSz = TEST_COMP_BUF_SZ;
#endif
    int res = 0;

    ExpectNotNull(key = test_comp_new(type));
    ExpectIntEQ(wc_CompositeKey_ImportPublic(key, pk, pkSz), 0);

    /* App E: s signs with an empty context, sCtx with composite_kat_ctx. */
    ExpectIntEQ(wc_CompositeKey_Verify(key, s, sSz, NULL, 0, composite_kat_msg,
        sizeof(composite_kat_msg), &res), 0);
    ExpectIntEQ(res, 1);
    res = 0;
    ExpectIntEQ(wc_CompositeKey_Verify(key, sCtx, sCtxSz, composite_kat_ctx,
        sizeof(composite_kat_ctx), composite_kat_msg,
        sizeof(composite_kat_msg), &res), 0);
    ExpectIntEQ(res, 1);
    res = 1;
    ExpectIntEQ(wc_CompositeKey_Verify(key, s, sSz, composite_kat_ctx,
        sizeof(composite_kat_ctx), composite_kat_msg,
        sizeof(composite_kat_msg), &res), 0);
    ExpectIntEQ(res, 0);

#ifdef WC_COMPOSITE_SIGN
    ExpectNotNull(buf = (byte*)XMALLOC(TEST_COMP_BUF_SZ, NULL,
        DYNAMIC_TYPE_TMP_BUFFER));
    ExpectIntEQ(wc_CompositeKey_ImportPrivate(key, sk, skSz), 0);
    ExpectIntEQ(wc_CompositeKey_ExportPublic(key, buf, &bufSz), 0);
    ExpectIntEQ(bufSz, pkSz);
    ExpectBufEQ(buf, pk, pkSz);
    bufSz = TEST_COMP_BUF_SZ;
    ExpectIntEQ(wc_CompositeKey_ExportPrivate(key, buf, &bufSz), 0);
    ExpectIntEQ(bufSz, skSz);
    ExpectBufEQ(buf, sk, skSz);
    XFREE(buf, NULL, DYNAMIC_TYPE_TMP_BUFFER);
#else
    (void)sk;
    (void)skSz;
#endif

    test_comp_delete(key);
    return EXPECT_RESULT();
}

#endif

int test_wc_composite_kat(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_HAVE_COMPOSITE_SIG) && defined(WC_COMPOSITE_VERIFY)
#ifdef WC_COMPOSITE_HAVE_MLDSA44_ED25519_SHA512
    ExpectIntEQ(test_comp_kat_row(WC_COMPOSITE_MLDSA44_ED25519_SHA512,
        composite_kat_mldsa44_ed25519_x5c +
            COMPOSITE_KAT_MLDSA44_ED25519_PK_OFF,
        COMPOSITE_KAT_MLDSA44_ED25519_PK_SZ,
        composite_kat_mldsa44_ed25519_sk_pkcs8 +
            COMPOSITE_KAT_MLDSA44_ED25519_SK_OFF,
        sizeof(composite_kat_mldsa44_ed25519_sk_pkcs8) -
            COMPOSITE_KAT_MLDSA44_ED25519_SK_OFF,
        composite_kat_mldsa44_ed25519_s,
        sizeof(composite_kat_mldsa44_ed25519_s),
        composite_kat_mldsa44_ed25519_s_ctx,
        sizeof(composite_kat_mldsa44_ed25519_s_ctx)), TEST_SUCCESS);
#endif
#ifdef WC_COMPOSITE_HAVE_MLDSA65_RSA3072_PSS_SHA512
    ExpectIntEQ(test_comp_kat_row(WC_COMPOSITE_MLDSA65_RSA3072_PSS_SHA512,
        composite_kat_mldsa65_rsa3072_pss_x5c +
            COMPOSITE_KAT_MLDSA65_RSA3072_PSS_PK_OFF,
        COMPOSITE_KAT_MLDSA65_RSA3072_PSS_PK_SZ,
        composite_kat_mldsa65_rsa3072_pss_sk_pkcs8 +
            COMPOSITE_KAT_MLDSA65_RSA3072_PSS_SK_OFF,
        sizeof(composite_kat_mldsa65_rsa3072_pss_sk_pkcs8) -
            COMPOSITE_KAT_MLDSA65_RSA3072_PSS_SK_OFF,
        composite_kat_mldsa65_rsa3072_pss_s,
        sizeof(composite_kat_mldsa65_rsa3072_pss_s),
        composite_kat_mldsa65_rsa3072_pss_s_ctx,
        sizeof(composite_kat_mldsa65_rsa3072_pss_s_ctx)), TEST_SUCCESS);
#endif
#ifdef WC_COMPOSITE_HAVE_MLDSA65_ECDSA_P256_SHA512
    ExpectIntEQ(test_comp_kat_row(WC_COMPOSITE_MLDSA65_ECDSA_P256_SHA512,
        composite_kat_mldsa65_ecdsa_p256_x5c +
            COMPOSITE_KAT_MLDSA65_ECDSA_P256_PK_OFF,
        COMPOSITE_KAT_MLDSA65_ECDSA_P256_PK_SZ,
        composite_kat_mldsa65_ecdsa_p256_sk_pkcs8 +
            COMPOSITE_KAT_MLDSA65_ECDSA_P256_SK_OFF,
        sizeof(composite_kat_mldsa65_ecdsa_p256_sk_pkcs8) -
            COMPOSITE_KAT_MLDSA65_ECDSA_P256_SK_OFF,
        composite_kat_mldsa65_ecdsa_p256_s,
        sizeof(composite_kat_mldsa65_ecdsa_p256_s),
        composite_kat_mldsa65_ecdsa_p256_s_ctx,
        sizeof(composite_kat_mldsa65_ecdsa_p256_s_ctx)), TEST_SUCCESS);
#endif
#endif
    return EXPECT_RESULT();
}

#if defined(TEST_COMP_KAT_ROWS) || defined(TEST_COMP_CERTGEN_CRL)
/* Write a minimal DER header for tag and len; returns its size. */
static word32 test_comp_hdr(byte* out, byte tag, word32 len)
{
    word32 i = 0;

    out[i++] = tag;
    if (len >= 0x100) {
        out[i++] = 0x82;
        out[i++] = (byte)(len >> 8);
    }
    else if (len >= 0x80) {
        out[i++] = 0x81;
    }
    out[i++] = (byte)len;
    return i;
}
#endif

#ifdef TEST_COMP_KAT_ROWS

/* Re-encode der with a NULL after the OID of its first AlgorithmIdentifier,
 * found at algOff past the outer header. */
static int test_comp_add_null(const byte* der, word32 derSz, word32 algOff,
    byte* out, word32* outSz)
{
    word32 hdr = (der[1] < 0x80) ? 2 : (word32)(2 + (der[1] & 0x7f));
    word32 at = hdr + algOff;
    word32 i;

    if ((derSz < at + 12) || (der[at] != 0x30) || (der[at + 1] != 0x0a)) {
        return BAD_FUNC_ARG;
    }
    i = test_comp_hdr(out, 0x30, derSz - hdr + 2);
    XMEMCPY(out + i, der + hdr, algOff);
    i += algOff;
    out[i++] = 0x30;
    out[i++] = 0x0c;
    XMEMCPY(out + i, der + at + 2, 10);
    i += 10;
    out[i++] = 0x05;
    out[i++] = 0x00;
    XMEMCPY(out + i, der + at + 12, derSz - at - 12);
    *outSz = i + derSz - at - 12;
    return 0;
}

#ifdef WC_COMPOSITE_SIGN
/* Turn a v1 PKCS #8 key into v2 with publicKey [1] = unused || pk, or an
 * empty [1] when pk is NULL. */
static word32 test_comp_pkcs8_v2(const byte* v1, word32 v1Sz, const byte* pk,
    word32 pkSz, byte unused, byte* out)
{
    word32 hdr = (v1[1] < 0x80) ? 2 : (word32)(2 + (v1[1] & 0x7f));
    word32 bodySz = v1Sz - hdr;
    word32 i = test_comp_hdr(out, 0x30,
        bodySz + ((pk == NULL) ? 2 : 4 + 1 + pkSz));

    XMEMCPY(out + i, v1 + hdr, bodySz);
    out[i + 2] = 1;
    i += bodySz;
    out[i++] = 0x81;
    if (pk == NULL) {
        out[i++] = 0;
        return i;
    }
    out[i++] = 0x82;
    out[i++] = (byte)((pkSz + 1) >> 8);
    out[i++] = (byte)(pkSz + 1);
    out[i++] = unused;
    XMEMCPY(out + i, pk, pkSz);
    return i + pkSz;
}

#ifdef WC_COMPOSITE_HAVE_MLDSA65_ECDSA_P256_SHA512
/* A component ECPrivateKey carrying publicKey imports; export drops it. */
static int test_comp_ecc_with_pub(int type, const byte* sk, word32 skSz)
{
    EXPECT_DECLS;
#ifdef HAVE_ECC_KEY_EXPORT
    wc_CompositeKey* key = NULL;
    ecc_key ecc;
    byte* buf = NULL;
    word32 idx = 0;
    word32 len = TEST_COMP_BUF_SZ;
    int ret;

    XMEMSET(&ecc, 0, sizeof(ecc));
    ExpectNotNull(key = test_comp_new(type));
    ExpectNotNull(buf = (byte*)XMALLOC(TEST_COMP_BUF_SZ, NULL,
        DYNAMIC_TYPE_TMP_BUFFER));
    ExpectIntEQ(wc_ecc_init(&ecc), 0);
    ExpectIntEQ(wc_EccPrivateKeyDecode(sk + MLDSA_SEED_SZ, &idx, &ecc,
        skSz - MLDSA_SEED_SZ), 0);
    ExpectIntEQ(wc_ecc_make_pub(&ecc, NULL), 0);
    ExpectIntGT(ret = wc_EccKeyToDer(&ecc, buf + MLDSA_SEED_SZ,
        TEST_COMP_BUF_SZ - MLDSA_SEED_SZ), (int)(skSz - MLDSA_SEED_SZ));
    if (buf != NULL) {
        XMEMCPY(buf, sk, MLDSA_SEED_SZ);
    }
    ExpectIntEQ(wc_CompositeKey_ImportPrivate(key, buf,
        (word32)(MLDSA_SEED_SZ + ret)), 0);
    ExpectIntEQ(wc_CompositeKey_ExportPrivate(key, buf, &len), 0);
    ExpectIntEQ(len, skSz);
    ExpectBufEQ(buf, sk, skSz);
    wc_ecc_free(&ecc);
    XFREE(buf, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    test_comp_delete(key);
#else
    (void)type;
    (void)sk;
    (void)skSz;
#endif
    return EXPECT_RESULT();
}
#endif
#endif /* WC_COMPOSITE_SIGN */

/* SPKI and PKCS #8 of an App E row: pk inside its x5c, sk_pkcs8, and the
 * offset of the raw key inside sk_pkcs8. */
static int test_comp_der_row(int type, const byte* pk, word32 pkSz,
    const byte* sk8, word32 sk8Sz, word32 skOff, WC_RNG* rng)
{
    EXPECT_DECLS;
    wc_CompositeKey* key = NULL;
    wc_CompositeKey* dec = NULL;
    byte* der = NULL;
    byte* buf = NULL;
    word32 derSz = 0;
    word32 bufSz = 0;
    word32 idx = 0;
    int other = wc_CompositeTypeNext(type);
    int ret = 0;
#if defined(WC_COMPOSITE_SIGN) && defined(WC_COMPOSITE_VERIFY)
    static const byte msg[] = "composite der";
    word32 sigSz = 0;
    int res = 0;
#endif

    if (other == WC_COMPOSITE_NONE) {
        other = wc_CompositeTypeNext(WC_COMPOSITE_NONE);
    }
    ExpectNotNull(key = test_comp_new(type));
    ExpectNotNull(dec = test_comp_new_untyped());
    ExpectNotNull(der = (byte*)XMALLOC(TEST_COMP_BUF_SZ, NULL,
        DYNAMIC_TYPE_TMP_BUFFER));
    ExpectNotNull(buf = (byte*)XMALLOC(TEST_COMP_BUF_SZ, NULL,
        DYNAMIC_TYPE_TMP_BUFFER));
    ExpectIntEQ(wc_CompositeKey_ImportPublic(key, pk, pkSz), 0);
    ExpectIntEQ(wc_CompositeKey_CheckPubKey(key, pk, pkSz), 0);
    ExpectIntEQ(wc_CompositeKey_CheckPubKey(key, pk, pkSz - 1),
        WC_NO_ERR_TRACE(PUBLIC_KEY_E));

    /* Our SPKI matches the one in the App E certificate. */
    ExpectIntGT(ret = wc_CompositeKey_PublicKeyToDer(key, NULL, 0, 1), 0);
    derSz = (word32)ret;
    ExpectIntEQ(wc_CompositeKey_PublicKeyToDer(key, der, derSz - 1, 1),
        WC_NO_ERR_TRACE(BUFFER_E));
    ExpectIntEQ(wc_CompositeKey_PublicKeyToDer(key, der, derSz, 1),
        (int)derSz);
    ExpectIntGT(derSz, pkSz);
    ExpectBufEQ(der, pk - (derSz - pkSz), derSz);
    ExpectIntEQ(wc_CompositeKey_PublicKeyToDer(key, buf,
        TEST_COMP_BUF_SZ, 0), (int)pkSz);
    ExpectBufEQ(buf, pk, pkSz);

    /* Decoding starts at *inOutIdx and stops at the end of the SPKI. */
    XMEMSET(buf, 0, 3);
    XMEMCPY(buf + 3, der, derSz);
    buf[3 + derSz] = 0x00;
    idx = 3;
    ExpectIntEQ(wc_CompositeKey_PublicKeyDecode(dec, buf, derSz + 4,
        &idx), 0);
    ExpectIntEQ(idx, derSz + 3);
    ExpectIntEQ(wc_CompositeKey_GetType(dec), type);

    /* A failed decode leaves a typed key typed and empty. */
    idx = 0;
    ExpectIntEQ(wc_CompositeKey_PublicKeyDecode(dec, der, derSz - 1, &idx),
        WC_NO_ERR_TRACE(ASN_PARSE_E));
    ExpectIntEQ(wc_CompositeKey_GetType(dec), type);
    bufSz = TEST_COMP_BUF_SZ;
    ExpectIntEQ(wc_CompositeKey_ExportPublic(dec, buf, &bufSz),
        WC_NO_ERR_TRACE(MISSING_KEY));

    /* Rejects: another type, truncation, NULL parameters, unused bits. */
    if (other != type) {
        idx = 0;
        ExpectIntEQ(wc_CompositeKey_SetType(dec, other), 0);
        ExpectIntEQ(wc_CompositeKey_PublicKeyDecode(dec, der, derSz,
            &idx), WC_NO_ERR_TRACE(ASN_PARSE_E));
        ExpectIntEQ(wc_CompositeKey_GetType(dec), other);
    }
    wc_CompositeKey_Free(dec);
    idx = 0;
    ExpectIntLT(wc_CompositeKey_PublicKeyDecode(dec, der, derSz - 1,
        &idx), 0);
    ExpectIntEQ(idx, 0);
    ExpectIntEQ(wc_CompositeKey_GetType(dec), WC_COMPOSITE_NONE);
    ExpectIntEQ(test_comp_add_null(der, derSz, 0, buf, &bufSz), 0);
    ExpectIntLT(wc_CompositeKey_PublicKeyDecode(dec, buf, bufSz, &idx),
        0);
    ExpectIntEQ(wc_CompositeKey_GetType(dec), WC_COMPOSITE_NONE);
    XMEMCPY(buf, der, derSz);
    buf[derSz - pkSz - 1] = 0x01;
    ExpectIntEQ(wc_CompositeKey_PublicKeyDecode(dec, buf, derSz, &idx),
        WC_NO_ERR_TRACE(ASN_PARSE_E));
    ExpectIntEQ(wc_CompositeKey_GetType(dec), WC_COMPOSITE_NONE);
#if defined(WOLFSSL_DER_TO_PEM) && defined(WOLFSSL_PEM_TO_DER) && \
    (defined(WOLFSSL_CERT_EXT) || defined(WOLFSSL_PUB_PEM_TO_DER))
    /* PEM through the generic PUBLIC KEY header. */
    ExpectIntGT(ret = wc_DerToPem(der, derSz, buf, TEST_COMP_BUF_SZ,
        PUBLICKEY_TYPE), 0);
    ExpectIntEQ(wc_PubKeyPemToDer(buf, ret, buf + ret,
        TEST_COMP_BUF_SZ - (word32)ret), (int)derSz);
    ExpectBufEQ(buf + ret, der, derSz);
#endif

#ifdef WC_COMPOSITE_SIGN
    /* App E sk_pkcs8 decodes into an untyped key and signs for pk. */
    wc_CompositeKey_Free(dec);
    idx = 0;
    ExpectIntEQ(wc_CompositeKey_PrivateKeyDecode(dec, sk8, sk8Sz, &idx), 0);
    ExpectIntEQ(idx, sk8Sz);
    ExpectIntEQ(wc_CompositeKey_GetType(dec), type);
#ifdef WC_COMPOSITE_VERIFY
    sigSz = TEST_COMP_BUF_SZ;
    ExpectIntEQ(wc_CompositeKey_Sign(dec, NULL, 0, buf, &sigSz, msg,
        sizeof(msg), rng), 0);
    ExpectIntEQ(wc_CompositeKey_Verify(key, buf, sigSz, NULL, 0, msg,
        sizeof(msg), &res), 0);
    ExpectIntEQ(res, 1);
#else
    (void)rng;
#endif

#ifdef HAVE_PKCS8
    /* The generic PKCS #8 offset reaches the raw key. */
    XMEMCPY(der, sk8, sk8Sz);
    idx = 0;
    ExpectIntEQ(wc_GetPkcs8TraditionalOffset(der, &idx, sk8Sz),
        (int)(sk8Sz - skOff));
    ExpectIntEQ(idx, skOff);

    /* Our encoding is App E's byte for byte. */
    ExpectIntEQ(wc_CompositeKey_PrivateKeyToDer(dec, NULL, 0),
        (int)sk8Sz);
    ExpectIntEQ(wc_CompositeKey_PrivateKeyToDer(dec, der, sk8Sz - 1),
        WC_NO_ERR_TRACE(BUFFER_E));
    ExpectIntEQ(wc_CompositeKey_PrivateKeyToDer(dec, der, sk8Sz),
        (int)sk8Sz);
    ExpectBufEQ(der, sk8, sk8Sz);
#else
    (void)skOff;
#endif
#if defined(WOLFSSL_DER_TO_PEM) && defined(WOLFSSL_PEM_TO_DER)
    /* PEM through the generic PRIVATE KEY header. */
    ExpectIntGT(ret = wc_DerToPem(sk8, sk8Sz, buf, TEST_COMP_BUF_SZ,
        PKCS8_PRIVATEKEY_TYPE), 0);
    ExpectIntEQ(wc_KeyPemToDer(buf, ret, der, TEST_COMP_BUF_SZ, NULL),
        (int)sk8Sz);
    ExpectBufEQ(der, sk8, sk8Sz);
#endif

    /* v2 with the matching publicKey decodes; a wrong or empty publicKey or
     * a non-zero unused-bits byte fails and leaves the key untyped. */
    derSz = test_comp_pkcs8_v2(sk8, sk8Sz, pk, pkSz, 0, der);
    wc_CompositeKey_Free(dec);
    idx = 0;
    ExpectIntEQ(wc_CompositeKey_PrivateKeyDecode(dec, der, derSz, &idx), 0);
    der[derSz - 1] ^= 0x01;
    wc_CompositeKey_Free(dec);
    idx = 0;
    ExpectIntEQ(wc_CompositeKey_PrivateKeyDecode(dec, der, derSz, &idx),
        WC_NO_ERR_TRACE(PUBLIC_KEY_E));
    ExpectIntEQ(wc_CompositeKey_GetType(dec), WC_COMPOSITE_NONE);
    derSz = test_comp_pkcs8_v2(sk8, sk8Sz, pk, pkSz, 1, der);
    ExpectIntEQ(wc_CompositeKey_PrivateKeyDecode(dec, der, derSz, &idx),
        WC_NO_ERR_TRACE(ASN_PARSE_E));
    ExpectIntEQ(wc_CompositeKey_GetType(dec), WC_COMPOSITE_NONE);
    derSz = test_comp_pkcs8_v2(sk8, sk8Sz, NULL, 0, 0, der);
    ExpectIntEQ(wc_CompositeKey_PrivateKeyDecode(dec, der, derSz, &idx),
        WC_NO_ERR_TRACE(ASN_PARSE_E));
    ExpectIntEQ(wc_CompositeKey_GetType(dec), WC_COMPOSITE_NONE);

    /* Decoding starts at *inOutIdx and stops at the end of the key. */
    if (der != NULL) {
        XMEMSET(der, 0, 3);
        XMEMCPY(der + 3, sk8, sk8Sz);
        der[3 + sk8Sz] = 0x00;
    }
    idx = 3;
    ExpectIntEQ(wc_CompositeKey_PrivateKeyDecode(dec, der, sk8Sz + 4, &idx),
        0);
    ExpectIntEQ(idx, sk8Sz + 3);

    /* A failed decode leaves a typed key typed and empty. */
    idx = 0;
    ExpectIntEQ(wc_CompositeKey_PrivateKeyDecode(dec, sk8, sk8Sz - 1, &idx),
        WC_NO_ERR_TRACE(ASN_PARSE_E));
    ExpectIntEQ(wc_CompositeKey_GetType(dec), type);
    bufSz = TEST_COMP_BUF_SZ;
    ExpectIntEQ(wc_CompositeKey_ExportPrivate(dec, buf, &bufSz),
        WC_NO_ERR_TRACE(MISSING_KEY));

    /* Rejects: truncation, NULL parameters, another type. */
    wc_CompositeKey_Free(dec);
    idx = 0;
    ExpectIntLT(wc_CompositeKey_PrivateKeyDecode(dec, sk8, sk8Sz - 1, &idx),
        0);
    ExpectIntEQ(idx, 0);
    ExpectIntEQ(wc_CompositeKey_GetType(dec), WC_COMPOSITE_NONE);
    ExpectIntEQ(test_comp_add_null(sk8, sk8Sz, 3, der, &derSz), 0);
    ExpectIntEQ(wc_CompositeKey_PrivateKeyDecode(dec, der, derSz, &idx),
        WC_NO_ERR_TRACE(ASN_PARSE_E));
    if (other != type) {
        ExpectIntEQ(wc_CompositeKey_SetType(dec, other), 0);
        ExpectIntEQ(wc_CompositeKey_PrivateKeyDecode(dec, sk8, sk8Sz, &idx),
            WC_NO_ERR_TRACE(ASN_PARSE_E));
        ExpectIntEQ(wc_CompositeKey_GetType(dec), other);
    }
#else
    (void)sk8;
    (void)sk8Sz;
    (void)skOff;
    (void)rng;
#endif

    XFREE(buf, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(der, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    test_comp_delete(dec);
    test_comp_delete(key);
    return EXPECT_RESULT();
}
#endif /* TEST_COMP_KAT_ROWS */

int test_wc_composite_der(void)
{
    EXPECT_DECLS;
#ifdef TEST_COMP_KAT_ROWS
    WC_RNG rng;

    XMEMSET(&rng, 0, sizeof(rng));
    ExpectIntEQ(wc_InitRng(&rng), 0);
#endif
#ifdef WC_COMPOSITE_HAVE_MLDSA44_ED25519_SHA512
    ExpectIntEQ(test_comp_der_row(WC_COMPOSITE_MLDSA44_ED25519_SHA512,
        composite_kat_mldsa44_ed25519_x5c +
            COMPOSITE_KAT_MLDSA44_ED25519_PK_OFF,
        COMPOSITE_KAT_MLDSA44_ED25519_PK_SZ,
        composite_kat_mldsa44_ed25519_sk_pkcs8,
        sizeof(composite_kat_mldsa44_ed25519_sk_pkcs8),
        COMPOSITE_KAT_MLDSA44_ED25519_SK_OFF, &rng), TEST_SUCCESS);
#endif
#ifdef WC_COMPOSITE_HAVE_MLDSA65_RSA3072_PSS_SHA512
    ExpectIntEQ(test_comp_der_row(WC_COMPOSITE_MLDSA65_RSA3072_PSS_SHA512,
        composite_kat_mldsa65_rsa3072_pss_x5c +
            COMPOSITE_KAT_MLDSA65_RSA3072_PSS_PK_OFF,
        COMPOSITE_KAT_MLDSA65_RSA3072_PSS_PK_SZ,
        composite_kat_mldsa65_rsa3072_pss_sk_pkcs8,
        sizeof(composite_kat_mldsa65_rsa3072_pss_sk_pkcs8),
        COMPOSITE_KAT_MLDSA65_RSA3072_PSS_SK_OFF, &rng), TEST_SUCCESS);
#endif
#ifdef WC_COMPOSITE_HAVE_MLDSA65_ECDSA_P256_SHA512
    ExpectIntEQ(test_comp_der_row(WC_COMPOSITE_MLDSA65_ECDSA_P256_SHA512,
        composite_kat_mldsa65_ecdsa_p256_x5c +
            COMPOSITE_KAT_MLDSA65_ECDSA_P256_PK_OFF,
        COMPOSITE_KAT_MLDSA65_ECDSA_P256_PK_SZ,
        composite_kat_mldsa65_ecdsa_p256_sk_pkcs8,
        sizeof(composite_kat_mldsa65_ecdsa_p256_sk_pkcs8),
        COMPOSITE_KAT_MLDSA65_ECDSA_P256_SK_OFF, &rng), TEST_SUCCESS);
    #ifdef WC_COMPOSITE_SIGN
    ExpectIntEQ(test_comp_ecc_with_pub(WC_COMPOSITE_MLDSA65_ECDSA_P256_SHA512,
        composite_kat_mldsa65_ecdsa_p256_sk_pkcs8 +
            COMPOSITE_KAT_MLDSA65_ECDSA_P256_SK_OFF,
        sizeof(composite_kat_mldsa65_ecdsa_p256_sk_pkcs8) -
            COMPOSITE_KAT_MLDSA65_ECDSA_P256_SK_OFF), TEST_SUCCESS);
    #endif
#endif
#ifdef TEST_COMP_KAT_ROWS
    wc_FreeRng(&rng);
#endif
    return EXPECT_RESULT();
}

#if defined(TEST_COMP_KAT_ROWS) && defined(WC_COMPOSITE_VERIFY) && \
    !defined(NO_CERTS) && !defined(WOLFCRYPT_ONLY)
    #define TEST_COMP_CERT_VERIFY
#endif
#if defined(TEST_COMP_CERT_VERIFY) && !defined(NO_TLS) && \
    !defined(NO_WOLFSSL_CLIENT) && !defined(NO_RSA) && defined(HAVE_ECC)
    #define TEST_COMP_CA_MIN
#endif
#if defined(TEST_COMP_CERT_VERIFY) && \
    defined(WC_COMPOSITE_HAVE_MLDSA65_ECDSA_P256_SHA512) && \
    defined(HAVE_ECC_SIGN)
    #define TEST_COMP_STRIP
#endif

#if defined(TEST_COMP_CERT_VERIFY) || defined(TEST_COMP_CERTGEN)
/* Verify cert with ca loaded as a user CA. */
static int test_comp_cm_verify(const byte* ca, word32 caSz, const byte* cert,
    word32 certSz)
{
    WOLFSSL_CERT_MANAGER* cm = wolfSSL_CertManagerNew();
    int ret = WC_NO_ERR_TRACE(MEMORY_E);

    if (cm != NULL) {
        ret = wolfSSL_CertManagerLoadCABufferType(cm, ca, (long)caSz,
            WOLFSSL_FILETYPE_ASN1, 0, 0, WOLFSSL_USER_CA);
    }
    if (ret == WOLFSSL_SUCCESS) {
        ret = wolfSSL_CertManagerVerifyBuffer(cm, cert, (long)certSz,
            WOLFSSL_FILETYPE_ASN1);
    }
    wolfSSL_CertManagerFree(cm);
    return ret;
}
#endif

#ifdef TEST_COMP_KAT_ROWS
#ifdef TEST_COMP_CERT_VERIFY
/* Last OID arc of each in-tree App E row. */
static const struct {
    int type;
    byte arc;
} test_comp_kat_arcs[] = {
#ifdef WC_COMPOSITE_HAVE_MLDSA44_ED25519_SHA512
    { WC_COMPOSITE_MLDSA44_ED25519_SHA512, 39 },
#endif
#ifdef WC_COMPOSITE_HAVE_MLDSA65_RSA3072_PSS_SHA512
    { WC_COMPOSITE_MLDSA65_RSA3072_PSS_SHA512, 41 },
#endif
#ifdef WC_COMPOSITE_HAVE_MLDSA65_ECDSA_P256_SHA512
    { WC_COMPOSITE_MLDSA65_ECDSA_P256_SHA512, 45 },
#endif
};

/* Arc of another compiled App E row, or 0 when there is none. */
static byte test_comp_other_arc(int type)
{
    size_t i;

    for (i = 0; i < sizeof(test_comp_kat_arcs) / sizeof(*test_comp_kat_arcs);
            i++) {
        if (test_comp_kat_arcs[i].type != type) {
            return test_comp_kat_arcs[i].arc;
        }
    }
    return 0;
}
#endif

#ifdef TEST_COMP_CA_MIN
/* Load ca as a trusted CA under the given RSA and ECC minimums in bits and
 * ML-DSA minimum in bytes. */
static int test_comp_ca_min(const byte* ca, word32 caSz, short rsaBits,
    short eccBits, short mlDsaSz)
{
    WOLFSSL_CTX* ctx = wolfSSL_CTX_new(wolfSSLv23_client_method());
    int ret = WC_NO_ERR_TRACE(MEMORY_E);

    if (ctx != NULL) {
        wolfSSL_CTX_set_verify(ctx, WOLFSSL_VERIFY_PEER, NULL);
        ctx->cm->minMlDsaKeySz = mlDsaSz;
        ret = wolfSSL_CTX_SetMinRsaKey_Sz(ctx, rsaBits);
    }
    if (ret == WOLFSSL_SUCCESS) {
        ret = wolfSSL_CTX_SetMinEccKey_Sz(ctx, eccBits);
    }
    if (ret == WOLFSSL_SUCCESS) {
        ret = wolfSSL_CTX_load_verify_buffer(ctx, ca, (long)caSz,
            WOLFSSL_FILETYPE_ASN1);
    }
    wolfSSL_CTX_free(ctx);
    return ret;
}
#endif

static int test_comp_parse(const byte* der, word32 derSz)
{
    DecodedCert cert;
    int ret;

    wc_InitDecodedCert(&cert, der, derSz, NULL);
    ret = wc_ParseCert(&cert, CERT_TYPE, NO_VERIFY, NULL);
    wc_FreeDecodedCert(&cert);
    return ret;
}

#ifdef TEST_COMP_CERT_VERIFY
/* Rebuild x5c into out with the first keep bytes of its signature followed by
 * tail; returns the new size, or 0 on error. */
static word32 test_comp_cert_sig(const byte* x5c, word32 x5cSz, word32 keep,
    const byte* tail, word32 tailSz, byte* out)
{
    DecodedCert cert;
    word32 algSz = 2 + 2 + TEST_COMP_OID_SZ;
    word32 tbsSz;
    word32 bitSz = 1 + keep + tailSz;
    word32 i = 0;

    wc_InitDecodedCert(&cert, x5c, x5cSz, NULL);
    if ((wc_ParseCert(&cert, CERT_TYPE, NO_VERIFY, NULL) == 0) &&
            (keep <= cert.sigLength)) {
        tbsSz = cert.sigIndex - cert.certBegin;
        i = test_comp_hdr(out, 0x30, tbsSz + algSz + 4 + bitSz);
        XMEMCPY(out + i, x5c + cert.certBegin, tbsSz);
        i += tbsSz;
        XMEMCPY(out + i, x5c + cert.sigIndex, algSz);
        i += algSz;
        i += test_comp_hdr(out + i, 0x03, bitSz);
        out[i++] = 0x00;
        XMEMCPY(out + i, cert.signature, keep);
        i += keep;
        if (tailSz > 0) {
            XMEMCPY(out + i, tail, tailSz);
            i += tailSz;
        }
    }
    wc_FreeDecodedCert(&cert);
    return i;
}
#endif

static int test_comp_cert_row(int type, const byte* x5c, word32 x5cSz,
    word32 pkOff, word32 pkSz, int sizeErr)
{
    EXPECT_DECLS;
    DecodedCert cert;
    byte* buf = NULL;
    word32 sigSz = 0;
    word32 i = 0;

    ExpectNotNull(buf = (byte*)XMALLOC(x5cSz + 8, NULL,
        DYNAMIC_TYPE_TMP_BUFFER));

    /* The App E certificate parses with the composite key and signature. */
    wc_InitDecodedCert(&cert, x5c, x5cSz, NULL);
    ExpectIntEQ(wc_ParseCert(&cert, CERT_TYPE, NO_VERIFY, NULL), 0);
    ExpectIntEQ(cert.keyOID, wc_CompositeTypeToOid(type));
    ExpectIntEQ(cert.signatureOID, wc_CompositeTypeToOid(type));
    ExpectIntEQ(cert.pubKeySize, pkSz);
    ExpectBufEQ(cert.publicKey, x5c + pkOff, pkSz);
    sigSz = cert.sigLength;
    wc_FreeDecodedCert(&cert);

#if defined(WC_COMPOSITE_VERIFY) && \
    (defined(OPENSSL_EXTRA) || defined(WOLFSSL_SMALL_CERT_VERIFY))
    ExpectIntEQ(wc_CheckCertSigPubKey(x5c, x5cSz, NULL, x5c + pkOff, pkSz,
        (int)wc_CompositeTypeToOid(type)), 0);
#endif
#ifdef TEST_COMP_CERT_VERIFY
    /* The self-signed cert verifies against itself, but not when altered. */
    ExpectIntEQ(test_comp_cm_verify(x5c, x5cSz, x5c, x5cSz),
        WOLFSSL_SUCCESS);
    if (buf != NULL) {
        XMEMCPY(buf, x5c, x5cSz);
        buf[x5cSz - 1] ^= 0x01;
    }
    ExpectIntEQ(test_comp_cm_verify(x5c, x5cSz, buf, x5cSz),
        WC_NO_ERR_TRACE(ASN_SIG_CONFIRM_E));

    /* A signature one byte short parses but does not verify. */
    if (buf != NULL) {
        ExpectIntGT(i = test_comp_cert_sig(x5c, x5cSz, sigSz - 1, NULL, 0,
            buf), 0);
    }
    ExpectIntEQ(test_comp_parse(buf, i), 0);
    ExpectIntEQ(test_comp_cm_verify(x5c, x5cSz, buf, i),
        WC_NO_ERR_TRACE(ASN_SIG_CONFIRM_E));
#else
    (void)sigSz;
    (void)i;
#endif
#ifdef TEST_COMP_CA_MIN
    /* The traditional component is held to the RSA and ECC minimums. */
    ExpectIntEQ(test_comp_ca_min(x5c, x5cSz, 3072, 256, 0), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_comp_ca_min(x5c, x5cSz, 4096, 528, 0), sizeErr);
#else
    (void)sizeErr;
#endif

    XFREE(buf, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    return EXPECT_RESULT();
}

/* Rejections that do not depend on the row, run on one App E cert. */
static int test_comp_cert_neg(int type, const byte* x5c, word32 x5cSz)
{
    EXPECT_DECLS;
    DecodedCert cert;
    byte* buf = NULL;
    word32 algOff = 0;
    word32 tbsOff = 0;
    word32 tbsAlgOff = 0;
    word32 i = 0;
#ifdef TEST_COMP_CERT_VERIFY
    byte arc = 0;
#endif
#ifdef TEST_COMP_CA_MIN
    wc_CompositeInfo info;
#endif

    (void)type;
    ExpectNotNull(buf = (byte*)XMALLOC(x5cSz + 8, NULL,
        DYNAMIC_TYPE_TMP_BUFFER));
    wc_InitDecodedCert(&cert, x5c, x5cSz, NULL);
    ExpectIntEQ(wc_ParseCert(&cert, CERT_TYPE, NO_VERIFY, NULL), 0);
    algOff = cert.sigIndex;
    tbsOff = cert.certBegin;
    wc_FreeDecodedCert(&cert);
    /* The TBS signature AlgorithmIdentifier is the first copy of the outer
     * one. */
    tbsAlgOff = tbsOff;
    while ((tbsAlgOff < algOff) && (XMEMCMP(x5c + tbsAlgOff, x5c + algOff,
            2 + 2 + TEST_COMP_OID_SZ) != 0)) {
        tbsAlgOff++;
    }
    ExpectIntLT(tbsAlgOff, algOff);

    /* Signature algorithm parameters must be absent. */
    if ((buf != NULL) && (test_comp_add_null(x5c, x5cSz, algOff - tbsOff, buf,
            &i) != 0)) {
        i = 0;
    }
    ExpectIntGT(i, 0);
    ExpectIntEQ(test_comp_parse(buf, i), WC_NO_ERR_TRACE(ASN_PARSE_E));
    i = 0;

#ifdef TEST_COMP_CERT_VERIFY
    /* Both signature OIDs naming another composite than the key. */
    arc = test_comp_other_arc(type);
    if ((buf != NULL) && (arc != 0) && (tbsAlgOff < algOff)) {
        XMEMCPY(buf, x5c, x5cSz);
        buf[algOff + 2 + 2 + TEST_COMP_OID_SZ - 1] = arc;
        buf[tbsAlgOff + 2 + 2 + TEST_COMP_OID_SZ - 1] = arc;
        ExpectIntEQ(test_comp_cm_verify(x5c, x5cSz, buf, x5cSz),
            WC_NO_ERR_TRACE(ASN_SIG_OID_E));
    }
#endif

    /* keyUsage with keyEncipherment, or with no signing bit, is rejected. */
    while ((i + 12 < x5cSz) && (XMEMCMP(x5c + i,
            "\x06\x03\x55\x1d\x0f\x01\x01\xff\x04\x04\x03\x02", 12) != 0)) {
        i++;
    }
    ExpectIntLT(i + 13, x5cSz);
    if ((buf != NULL) && (i + 13 < x5cSz)) {
        XMEMCPY(buf, x5c, x5cSz);
        buf[i + 12] = 0x05;
        buf[i + 13] = 0xa0;
    }
    ExpectIntEQ(test_comp_parse(buf, x5cSz), WC_NO_ERR_TRACE(KEYUSAGE_E));
    if ((buf != NULL) && (i + 13 < x5cSz)) {
        buf[i + 12] = 0x00;
        buf[i + 13] = 0x00;
    }
    ExpectIntEQ(test_comp_parse(buf, x5cSz), WC_NO_ERR_TRACE(KEYUSAGE_E));

#ifdef TEST_COMP_CA_MIN
    /* The ML-DSA component is held to the ML-DSA minimum. */
    ExpectIntEQ(wc_CompositeTypeGetInfo(type, &info), 0);
    ExpectIntEQ(test_comp_ca_min(x5c, x5cSz, 3072, 256,
        (short)info.firstKeySz), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_comp_ca_min(x5c, x5cSz, 3072, 256,
        (short)(info.firstKeySz + 1)), WC_NO_ERR_TRACE(MLDSA_KEY_SIZE_E));
#endif

    XFREE(buf, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    return EXPECT_RESULT();
}

#ifdef TEST_COMP_STRIP
/* Replace the ECDSA part of the App E signature with a valid ECDSA signature
 * over the TBS alone; the composite must still reject it. */
static int test_comp_cert_strip(const byte* x5c, word32 x5cSz,
    const byte* sk, word32 skSz, WC_RNG* rng)
{
    EXPECT_DECLS;
    DecodedCert cert;
    ecc_key ecc;
    byte* out = NULL;
    byte hash[WC_SHA256_DIGEST_SIZE];
    byte eccSig[ECC_MAX_SIG_SIZE];
    word32 eccSigSz = sizeof(eccSig);
    word32 idx = 0;
    word32 i = 0;

    XMEMSET(&ecc, 0, sizeof(ecc));
    ExpectNotNull(out = (byte*)XMALLOC(x5cSz + 64, NULL,
        DYNAMIC_TYPE_TMP_BUFFER));
    wc_InitDecodedCert(&cert, x5c, x5cSz, NULL);
    ExpectIntEQ(wc_ParseCert(&cert, CERT_TYPE, NO_VERIFY, NULL), 0);
    ExpectIntEQ(wc_ecc_init(&ecc), 0);
    ExpectIntEQ(wc_EccPrivateKeyDecode(sk + MLDSA_SEED_SZ, &idx, &ecc,
        skSz - MLDSA_SEED_SZ), 0);
    ExpectIntEQ(wc_Sha256Hash(x5c + cert.certBegin,
        cert.sigIndex - cert.certBegin, hash), 0);
    wc_FreeDecodedCert(&cert);
    ExpectIntEQ(wc_ecc_sign_hash(hash, sizeof(hash), eccSig, &eccSigSz, rng,
        &ecc), 0);

    if ((out != NULL) && EXPECT_SUCCESS()) {
        ExpectIntGT(i = test_comp_cert_sig(x5c, x5cSz, WC_MLDSA_65_SIG_SIZE,
            eccSig, eccSigSz, out), 0);
    }
    ExpectIntEQ(test_comp_parse(out, i), 0);
    ExpectIntEQ(test_comp_cm_verify(x5c, x5cSz, out, i),
        WC_NO_ERR_TRACE(ASN_SIG_CONFIRM_E));

    wc_ecc_free(&ecc);
    XFREE(out, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    return EXPECT_RESULT();
}
#endif
#endif /* TEST_COMP_KAT_ROWS */

int test_wc_composite_cert(void)
{
    EXPECT_DECLS;
#ifdef TEST_COMP_STRIP
    WC_RNG rng;
#endif

#ifdef WC_COMPOSITE_HAVE_MLDSA44_ED25519_SHA512
    ExpectIntEQ(test_comp_cert_row(WC_COMPOSITE_MLDSA44_ED25519_SHA512,
        composite_kat_mldsa44_ed25519_x5c,
        sizeof(composite_kat_mldsa44_ed25519_x5c),
        COMPOSITE_KAT_MLDSA44_ED25519_PK_OFF,
        COMPOSITE_KAT_MLDSA44_ED25519_PK_SZ,
        WC_NO_ERR_TRACE(ECC_KEY_SIZE_E)), TEST_SUCCESS);
#endif
#ifdef WC_COMPOSITE_HAVE_MLDSA65_RSA3072_PSS_SHA512
    ExpectIntEQ(test_comp_cert_row(WC_COMPOSITE_MLDSA65_RSA3072_PSS_SHA512,
        composite_kat_mldsa65_rsa3072_pss_x5c,
        sizeof(composite_kat_mldsa65_rsa3072_pss_x5c),
        COMPOSITE_KAT_MLDSA65_RSA3072_PSS_PK_OFF,
        COMPOSITE_KAT_MLDSA65_RSA3072_PSS_PK_SZ,
        WC_NO_ERR_TRACE(RSA_KEY_SIZE_E)), TEST_SUCCESS);
#endif
#ifdef WC_COMPOSITE_HAVE_MLDSA65_ECDSA_P256_SHA512
    ExpectIntEQ(test_comp_cert_row(WC_COMPOSITE_MLDSA65_ECDSA_P256_SHA512,
        composite_kat_mldsa65_ecdsa_p256_x5c,
        sizeof(composite_kat_mldsa65_ecdsa_p256_x5c),
        COMPOSITE_KAT_MLDSA65_ECDSA_P256_PK_OFF,
        COMPOSITE_KAT_MLDSA65_ECDSA_P256_PK_SZ,
        WC_NO_ERR_TRACE(ECC_KEY_SIZE_E)), TEST_SUCCESS);
#endif
#if defined(WC_COMPOSITE_HAVE_MLDSA44_ED25519_SHA512)
    ExpectIntEQ(test_comp_cert_neg(WC_COMPOSITE_MLDSA44_ED25519_SHA512,
        composite_kat_mldsa44_ed25519_x5c,
        sizeof(composite_kat_mldsa44_ed25519_x5c)), TEST_SUCCESS);
#elif defined(WC_COMPOSITE_HAVE_MLDSA65_RSA3072_PSS_SHA512)
    ExpectIntEQ(test_comp_cert_neg(WC_COMPOSITE_MLDSA65_RSA3072_PSS_SHA512,
        composite_kat_mldsa65_rsa3072_pss_x5c,
        sizeof(composite_kat_mldsa65_rsa3072_pss_x5c)), TEST_SUCCESS);
#elif defined(WC_COMPOSITE_HAVE_MLDSA65_ECDSA_P256_SHA512)
    ExpectIntEQ(test_comp_cert_neg(WC_COMPOSITE_MLDSA65_ECDSA_P256_SHA512,
        composite_kat_mldsa65_ecdsa_p256_x5c,
        sizeof(composite_kat_mldsa65_ecdsa_p256_x5c)), TEST_SUCCESS);
#endif
#ifdef TEST_COMP_STRIP
    XMEMSET(&rng, 0, sizeof(rng));
    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectIntEQ(test_comp_cert_strip(composite_kat_mldsa65_ecdsa_p256_x5c,
        sizeof(composite_kat_mldsa65_ecdsa_p256_x5c),
        composite_kat_mldsa65_ecdsa_p256_sk_pkcs8 +
            COMPOSITE_KAT_MLDSA65_ECDSA_P256_SK_OFF,
        sizeof(composite_kat_mldsa65_ecdsa_p256_sk_pkcs8) -
            COMPOSITE_KAT_MLDSA65_ECDSA_P256_SK_OFF, &rng), TEST_SUCCESS);
    wc_FreeRng(&rng);
#endif
    return EXPECT_RESULT();
}

#if defined(WOLFSSL_HAVE_COMPOSITE_SIG) && defined(WC_COMPOSITE_VERIFY) && \
    !defined(NO_CERTS) && !defined(WOLFCRYPT_ONLY) && \
    !defined(NO_FILESYSTEM) && defined(WOLFSSL_PEM_TO_DER)
    #define TEST_COMP_CERT_FILES

/* The committed leaf verifies under its root and, when given, its CA. */
static int test_comp_file_chain(const char* root, const char* ca,
    const char* leaf)
{
    EXPECT_DECLS;
    WOLFSSL_CERT_MANAGER* cm = NULL;

    ExpectNotNull(cm = wolfSSL_CertManagerNew());
    ExpectIntEQ(wolfSSL_CertManagerLoadCA(cm, root, NULL), WOLFSSL_SUCCESS);
    if (ca != NULL) {
        ExpectIntEQ(wolfSSL_CertManagerLoadCA(cm, ca, NULL), WOLFSSL_SUCCESS);
    }
    ExpectIntEQ(wolfSSL_CertManagerVerify(cm, leaf, WOLFSSL_FILETYPE_PEM),
        WOLFSSL_SUCCESS);
    wolfSSL_CertManagerFree(cm);
    return EXPECT_RESULT();
}
#endif

int test_wc_composite_cert_files(void)
{
    EXPECT_DECLS;
#ifdef TEST_COMP_CERT_FILES
#ifdef WC_COMPOSITE_HAVE_MLDSA65_ECDSA_P256_SHA512
    ExpectIntEQ(test_comp_file_chain(
        "./certs/composite/mldsa65-ecdsa-p256-root-cert.pem",
        "./certs/composite/mldsa65-ecdsa-p256-ca-cert.pem",
        "./certs/composite/mldsa65-ecdsa-p256-leaf-cert.pem"), TEST_SUCCESS);
#endif
#ifdef WC_COMPOSITE_HAVE_MLDSA44_ED25519_SHA512
    ExpectIntEQ(test_comp_file_chain(
        "./certs/composite/mldsa44-ed25519-root-cert.pem",
        "./certs/composite/mldsa44-ed25519-ca-cert.pem",
        "./certs/composite/mldsa44-ed25519-leaf-cert.pem"), TEST_SUCCESS);
#endif
#ifdef WC_COMPOSITE_HAVE_MLDSA87_RSA4096_PSS_SHA512
    ExpectIntEQ(test_comp_file_chain(
        "./certs/composite/mldsa87-rsa4096-pss-root-cert.pem",
        "./certs/composite/mldsa87-rsa4096-pss-ca-cert.pem",
        "./certs/composite/mldsa87-rsa4096-pss-leaf-cert.pem"), TEST_SUCCESS);
#endif
#if defined(WC_COMPOSITE_HAVE_MLDSA44_RSA2048_PKCS15_SHA256) && \
    defined(WC_COMPOSITE_HAVE_MLDSA65_ECDSA_P256_SHA512)
    ExpectIntEQ(test_comp_file_chain(
        "./certs/composite/mldsa44-rsa2048-pkcs15-root-cert.pem", NULL,
        "./certs/composite/mldsa44-rsa2048-pkcs15-leaf-cert.pem"),
        TEST_SUCCESS);
#endif
#endif
    return EXPECT_RESULT();
}

#if defined(WOLFSSL_HAVE_COMPOSITE_SIG) && defined(WC_COMPOSITE_SIGN) && \
    !defined(NO_TLS) && !defined(NO_WOLFSSL_SERVER) && \
    !defined(NO_FILESYSTEM) && defined(WOLFSSL_PEM_TO_DER)
    #define TEST_COMP_CTX_LOAD
#endif

/* Composite and ML-DSA keys load into a context as DER and PEM unless below
 * the ML-DSA minimum, a PKCS #1 v1.5 row's key does not, and a cert's key
 * size is checked only when the context verifies. */
int test_wc_composite_ctx_load(void)
{
    EXPECT_DECLS;
#ifdef TEST_COMP_CTX_LOAD
    static const struct {
        const char* file;
        int format;
        short minMlDsa;     /* 0 keeps the default */
        int ret;
    } keys[] = {
    #ifdef WC_COMPOSITE_HAVE_MLDSA65_ECDSA_P256_SHA512
        { "./certs/composite/mldsa65-ecdsa-p256-leaf-key.der",
          WOLFSSL_FILETYPE_ASN1, 0, WOLFSSL_SUCCESS },
        { "./certs/composite/mldsa65-ecdsa-p256-leaf-key.pem",
          WOLFSSL_FILETYPE_PEM, 0, WOLFSSL_SUCCESS },
        { "./certs/composite/mldsa65-ecdsa-p256-leaf-key.pem",
          WOLFSSL_FILETYPE_PEM, 0x7fff, WC_NO_ERR_TRACE(MLDSA_KEY_SIZE_E) },
    #endif
    #if defined(WOLFSSL_HAVE_MLDSA) && !defined(WOLFSSL_NO_ML_DSA_44) && \
        !defined(WOLFSSL_MLDSA_NO_SIGN) && !defined(WOLFSSL_MLDSA_NO_ASN1)
        { "./certs/mldsa/mldsa44-key.der", WOLFSSL_FILETYPE_ASN1, 0,
          WOLFSSL_SUCCESS },
        { "./certs/mldsa/mldsa44-key.pem", WOLFSSL_FILETYPE_PEM, 0,
          WOLFSSL_SUCCESS },
    #endif
        { NULL, 0, 0, 0 }
    };
    WOLFSSL_CTX* ctx = NULL;
#if defined(WC_COMPOSITE_HAVE_MLDSA44_RSA2048_PKCS15_SHA256) && \
    defined(WC_COMPOSITE_VERIFY)
    const int pkcs15 = WC_COMPOSITE_MLDSA44_RSA2048_PKCS15_SHA256;
    wc_CompositeKey* k = NULL;
    WC_RNG rng;
    byte* der = NULL;
    int derSz = 0;
#endif
    byte* buf = NULL;
    size_t bufSz = 0;
    int i;

    for (i = 0; EXPECT_SUCCESS() && (keys[i].file != NULL); i++) {
        ExpectNotNull(ctx = wolfSSL_CTX_new(wolfSSLv23_server_method()));
        if ((ctx != NULL) && (keys[i].minMlDsa != 0)) {
            ctx->minMlDsaKeySz = keys[i].minMlDsa;
        }
        ExpectIntEQ(load_file(keys[i].file, &buf, &bufSz), 0);
        ExpectIntEQ(wolfSSL_CTX_use_PrivateKey_buffer(ctx, buf, (long)bufSz,
            keys[i].format), keys[i].ret);
        XFREE(buf, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        buf = NULL;
        wolfSSL_CTX_free(ctx);
        ctx = NULL;
    }

#if defined(WC_COMPOSITE_HAVE_MLDSA44_RSA2048_PKCS15_SHA256) && \
    defined(WC_COMPOSITE_VERIFY) && defined(HAVE_PKCS8)
    XMEMSET(&rng, 0, sizeof(rng));
    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectNotNull(der = (byte*)XMALLOC(TEST_COMP_BUF_SZ, NULL,
        DYNAMIC_TYPE_TMP_BUFFER));
    ExpectNotNull(k = test_comp_new(pkcs15));
    ExpectIntEQ(test_comp_make(k, pkcs15, &rng), 0);
    ExpectIntGT(derSz = wc_CompositeKey_PrivateKeyToDer(k, der,
        TEST_COMP_BUF_SZ), 0);
    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfSSLv23_server_method()));
    ExpectIntEQ(wolfSSL_CTX_use_PrivateKey_buffer(ctx, der, derSz,
        WOLFSSL_FILETYPE_ASN1), WC_NO_ERR_TRACE(SIG_TYPE_E));
    wolfSSL_CTX_free(ctx);
    ctx = NULL;
    test_comp_delete(k);
    XFREE(der, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    wc_FreeRng(&rng);
#endif

#ifdef WC_COMPOSITE_HAVE_MLDSA65_ECDSA_P256_SHA512
    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfSSLv23_server_method()));
    if (ctx != NULL) {
        ctx->minMlDsaKeySz = 0x7fff;
    }
    ExpectIntEQ(load_file("./certs/composite/mldsa65-ecdsa-p256-leaf-cert.der",
        &buf, &bufSz), 0);
    wolfSSL_CTX_set_verify(ctx, WOLFSSL_VERIFY_PEER, NULL);
    ExpectIntEQ(wolfSSL_CTX_use_certificate_buffer(ctx, buf, (long)bufSz,
        WOLFSSL_FILETYPE_ASN1), WC_NO_ERR_TRACE(MLDSA_KEY_SIZE_E));
    wolfSSL_CTX_set_verify(ctx, WOLFSSL_VERIFY_NONE, NULL);
    ExpectIntEQ(wolfSSL_CTX_use_certificate_buffer(ctx, buf, (long)bufSz,
        WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);
    XFREE(buf, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    wolfSSL_CTX_free(ctx);
#endif
#endif
    return EXPECT_RESULT();
}

#ifdef TEST_COMP_CERTGEN
#define TEST_COMP_CERT_SZ   12288

#if !defined(WOLFSSL_NO_ML_DSA_87) && !defined(WOLFSSL_MLDSA_NO_SIGN) && \
    !defined(WOLFSSL_MLDSA_NO_MAKE_KEY) && !defined(WOLFSSL_MLDSA_NO_ASN1)
    #define TEST_COMP_CHAIN_MLDSA
#endif
#if defined(HAVE_ECC) && defined(HAVE_ECC_SIGN) && defined(HAVE_ECC_VERIFY) && \
    defined(HAVE_ECC_KEY_EXPORT) && !defined(NO_SHA256) && \
    (!defined(NO_ECC256) || defined(HAVE_ALL_CURVES)) && \
    (ECC_MIN_KEY_SZ <= 256)
    #define TEST_COMP_CHAIN_ECC
#endif

/* Issue a cert for the subject key signed by the issuer key, self-signed when
 * iss is NULL. Returns the DER size. */
static int test_comp_issue(byte* der, const char* cn, int isCA, int subjType,
    void* subjKey, const byte* iss, int issSz, int issType, void* issKey,
    int sigType, WC_RNG* rng)
{
    Cert cert;
    int ret = wc_InitCert(&cert);

    if (ret == 0) {
        XSTRNCPY(cert.subject.commonName, cn, CTC_NAME_SIZE - 1);
        cert.isCA = isCA;
        cert.sigType = sigType;
        ret = wc_SetKeyUsage(&cert, isCA ? "keyCertSign,cRLSign" :
            "digitalSignature");
    }
    if (ret == 0) {
        ret = wc_SetSubjectKeyIdFromPublicKey_ex(&cert, subjType, subjKey);
    }
    if ((ret == 0) && (iss != NULL)) {
        ret = wc_SetIssuerBuffer(&cert, iss, issSz);
    }
    if (ret == 0) {
        ret = wc_SetAuthKeyIdFromPublicKey_ex(&cert, issType, issKey);
    }
    if (ret == 0) {
        ret = wc_MakeCert_ex(&cert, der, TEST_COMP_CERT_SZ, subjType, subjKey,
            rng);
    }
    if (ret > 0) {
        ret = wc_SignCert_ex(cert.bodySz, sigType, der, TEST_COMP_CERT_SZ,
            issType, issKey, rng);
    }
    return ret;
}

/* Copy the SKID and AKID of der. */
static int test_comp_ids(const byte* der, int derSz, byte* skid, byte* akid)
{
    EXPECT_DECLS;
    DecodedCert dc;

    wc_InitDecodedCert(&dc, der, (word32)derSz, NULL);
    ExpectIntEQ(wc_ParseCert(&dc, CERT_TYPE, NO_VERIFY, NULL), 0);
    ExpectIntEQ(dc.extSubjKeyIdSz, WC_ASN_KEYID_SZ);
    ExpectIntEQ(dc.extAuthKeyIdSz, WC_ASN_KEYID_SZ);
    if (EXPECT_SUCCESS()) {
        XMEMCPY(skid, dc.extSubjKeyId, WC_ASN_KEYID_SZ);
        XMEMCPY(akid, dc.extAuthKeyId, WC_ASN_KEYID_SZ);
    }
    wc_FreeDecodedCert(&dc);
    return EXPECT_RESULT();
}

#ifdef WOLFSSL_CERT_REQ
/* A composite CSR verifies its own signature, and fails once it changes. */
static int test_comp_csr(wc_CompositeKey* key, int sigType, byte* der,
    WC_RNG* rng)
{
    EXPECT_DECLS;
    DecodedCert dc;
    Cert cert;
    int derSz = 0;

    ExpectIntEQ(wc_InitCert(&cert), 0);
    XSTRNCPY(cert.subject.commonName, "composite csr", CTC_NAME_SIZE - 1);
    cert.sigType = sigType;
    ExpectIntGT(wc_MakeCertReq_ex(&cert, der, TEST_COMP_CERT_SZ,
        COMPOSITE_TYPE, key), 0);
    ExpectIntGT(derSz = wc_SignCert_ex(cert.bodySz, sigType, der,
        TEST_COMP_CERT_SZ, COMPOSITE_TYPE, key, rng), 0);
    if (EXPECT_SUCCESS()) {
        wc_InitDecodedCert(&dc, der, (word32)derSz, NULL);
        ExpectIntEQ(wc_ParseCert(&dc, CERTREQ_TYPE, VERIFY, NULL), 0);
        ExpectIntEQ(dc.signatureOID, sigType);
        wc_FreeDecodedCert(&dc);
        der[derSz - 1] ^= 0x01;
        wc_InitDecodedCert(&dc, der, (word32)derSz, NULL);
        ExpectIntNE(wc_ParseCert(&dc, CERTREQ_TYPE, VERIFY, NULL), 0);
        wc_FreeDecodedCert(&dc);
    }
    return EXPECT_RESULT();
}
#endif

#ifdef TEST_COMP_CERTGEN_CRL
/* Load crl into a fresh cert manager holding only ca. */
static int test_comp_crl_load(const byte* ca, int caSz, const byte* crl,
    int crlSz)
{
    WOLFSSL_CERT_MANAGER* cm = wolfSSL_CertManagerNew();
    int ret = WC_NO_ERR_TRACE(MEMORY_E);

    if (cm != NULL) {
        ret = wolfSSL_CertManagerLoadCABuffer(cm, ca, (long)caSz,
            WOLFSSL_FILETYPE_ASN1);
    }
    if (ret == WOLFSSL_SUCCESS) {
        ret = wolfSSL_CertManagerEnableCRL(cm, 0);
    }
    if (ret == WOLFSSL_SUCCESS) {
        ret = wolfSSL_CertManagerLoadCRLBuffer(cm, crl, (long)crlSz,
            WOLFSSL_FILETYPE_ASN1);
    }
    wolfSSL_CertManagerFree(cm);
    return ret;
}

/* A CRL signed by the composite CA loads under it, and fails once the
 * signature changes. */
static int test_comp_crl(const byte* ca, int caSz, wc_CompositeKey* key,
    int sigType, WC_RNG* rng)
{
    EXPECT_DECLS;
    static const byte thisUpdate[] = "260101000000Z";
    static const byte nextUpdate[] = "491231235959Z";
    DecodedCert dc;
    byte issuer[256];
    byte* tbs = NULL;
    byte* crl = NULL;
    word32 issuerSz = 0;
    int tbsSz = 0;
    int crlSz = 0;

    wc_InitDecodedCert(&dc, ca, (word32)caSz, NULL);
    ExpectIntEQ(wc_ParseCert(&dc, CERT_TYPE, NO_VERIFY, NULL), 0);
    ExpectIntLT(dc.subjectRawLen, (int)sizeof(issuer) - 4);
    if (EXPECT_SUCCESS()) {
        issuerSz = test_comp_hdr(issuer, ASN_SEQUENCE | ASN_CONSTRUCTED,
            (word32)dc.subjectRawLen);
        XMEMCPY(issuer + issuerSz, dc.subjectRaw, (size_t)dc.subjectRawLen);
        issuerSz += (word32)dc.subjectRawLen;
    }
    wc_FreeDecodedCert(&dc);

    ExpectNotNull(tbs = (byte*)XMALLOC(TEST_COMP_CERT_SZ, NULL,
        DYNAMIC_TYPE_TMP_BUFFER));
    ExpectNotNull(crl = (byte*)XMALLOC(TEST_COMP_CERT_SZ, NULL,
        DYNAMIC_TYPE_TMP_BUFFER));
    ExpectIntGT(tbsSz = wc_MakeCRL_ex(issuer, issuerSz, thisUpdate,
        ASN_UTC_TIME, nextUpdate, ASN_UTC_TIME, NULL, NULL, 0, sigType, 2, tbs,
        TEST_COMP_CERT_SZ), 0);
    ExpectIntGT(crlSz = wc_SignCRL_ex2(tbs, tbsSz, sigType, crl,
        TEST_COMP_CERT_SZ, COMPOSITE_TYPE, key, rng), 0);

    ExpectIntEQ(test_comp_crl_load(ca, caSz, crl, crlSz), WOLFSSL_SUCCESS);
    if (EXPECT_SUCCESS()) {
        crl[crlSz - 1] ^= 0x01;
        ExpectIntEQ(test_comp_crl_load(ca, caSz, crl, crlSz),
            WC_NO_ERR_TRACE(ASN_CRL_CONFIRM_E));
    }

    XFREE(crl, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(tbs, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    return EXPECT_RESULT();
}
#endif

/* Self-signed cert, CSR and CRL for one row. */
static int test_comp_certgen_row(int type, WC_RNG* rng)
{
    EXPECT_DECLS;
    wc_CompositeKey* key = NULL;
    byte* der = NULL;
    byte* pub = NULL;
    byte skid[WC_ASN_KEYID_SZ];
    byte akid[WC_ASN_KEYID_SZ];
    byte hash[WC_ASN_KEYID_SZ];
    int sigType = (int)wc_CompositeTypeToOid(type);
    int other = wc_CompositeTypeNext(type);
    int derSz = 0;
    int pubSz = 0;

    if (other == WC_COMPOSITE_NONE) {
        other = wc_CompositeTypeNext(WC_COMPOSITE_NONE);
    }
    ExpectNotNull(key = test_comp_new(type));
    ExpectIntEQ(test_comp_make(key, type, rng), 0);
    ExpectNotNull(der = (byte*)XMALLOC(TEST_COMP_CERT_SZ, NULL,
        DYNAMIC_TYPE_TMP_BUFFER));
    ExpectNotNull(pub = (byte*)XMALLOC(WC_COMPOSITE_MAX_PUB_SZ, NULL,
        DYNAMIC_TYPE_TMP_BUFFER));

    /* The SKID hashes the BIT STRING contents of the public key. */
    ExpectIntGT(derSz = test_comp_issue(der, "composite root", 1,
        COMPOSITE_TYPE, key, NULL, 0, COMPOSITE_TYPE, key, sigType, rng), 0);
    ExpectIntEQ(test_comp_cm_verify(der, (word32)derSz, der, (word32)derSz),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(test_comp_ids(der, derSz, skid, akid), TEST_SUCCESS);
    ExpectIntGT(pubSz = wc_CompositeKey_PublicKeyToDer(key, pub,
        WC_COMPOSITE_MAX_PUB_SZ, 0), 0);
    ExpectIntEQ(wc_Hash(WC_ASN_KEYID_HASH_TYPE, pub, (word32)pubSz, hash,
        sizeof(hash)), 0);
    ExpectBufEQ(skid, hash, sizeof(hash));
    ExpectBufEQ(akid, hash, sizeof(hash));
#ifdef TEST_COMP_CERTGEN_CRL
    ExpectIntEQ(test_comp_crl(der, derSz, key, sigType, rng), TEST_SUCCESS);
#endif
    /* Another algorithm's OID and an ECDSA OID do not sign with this key. */
    if (other != type) {
        ExpectIntEQ(test_comp_issue(der, "composite root", 1, COMPOSITE_TYPE,
            key, NULL, 0, COMPOSITE_TYPE, key,
            (int)wc_CompositeTypeToOid(other), rng),
            WC_NO_ERR_TRACE(ALGO_ID_E));
    }
    ExpectIntEQ(test_comp_issue(der, "composite root", 1, COMPOSITE_TYPE, key,
        NULL, 0, COMPOSITE_TYPE, key, CTC_SHA256wECDSA, rng),
        WC_NO_ERR_TRACE(ALGO_ID_E));
#ifdef WOLFSSL_CERT_REQ
    ExpectIntEQ(test_comp_csr(key, sigType, der, rng), TEST_SUCCESS);
#endif

    XFREE(pub, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(der, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    test_comp_delete(key);
    return EXPECT_RESULT();
}

/* The leaf verifies under the root, and its AKID is the root's SKID. */
static int test_comp_chain(int rootType, void* rootKey, int sigType,
    int leafType, void* leafKey, WC_RNG* rng)
{
    EXPECT_DECLS;
    byte* root = NULL;
    byte* leaf = NULL;
    byte rootSkid[WC_ASN_KEYID_SZ];
    byte leafSkid[WC_ASN_KEYID_SZ];
    byte leafAkid[WC_ASN_KEYID_SZ];
    int rootSz = 0;
    int leafSz = 0;

    ExpectNotNull(root = (byte*)XMALLOC(TEST_COMP_CERT_SZ, NULL,
        DYNAMIC_TYPE_TMP_BUFFER));
    ExpectNotNull(leaf = (byte*)XMALLOC(TEST_COMP_CERT_SZ, NULL,
        DYNAMIC_TYPE_TMP_BUFFER));
    ExpectIntGT(rootSz = test_comp_issue(root, "chain root", 1, rootType,
        rootKey, NULL, 0, rootType, rootKey, sigType, rng), 0);
    ExpectIntGT(leafSz = test_comp_issue(leaf, "chain leaf", 0, leafType,
        leafKey, root, rootSz, rootType, rootKey, sigType, rng), 0);
    ExpectIntEQ(test_comp_cm_verify(root, (word32)rootSz, leaf,
        (word32)leafSz), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_comp_ids(root, rootSz, rootSkid, leafAkid),
        TEST_SUCCESS);
    ExpectIntEQ(test_comp_ids(leaf, leafSz, leafSkid, leafAkid),
        TEST_SUCCESS);
    ExpectBufEQ(leafAkid, rootSkid, sizeof(rootSkid));
    ExpectBufNE(leafSkid, rootSkid, sizeof(rootSkid));

    XFREE(leaf, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(root, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    return EXPECT_RESULT();
}

/* Composite root and leaf, composite to ML-DSA-87 both ways, and an ECDSA
 * P-256 root over a composite leaf. */
static int test_comp_chains(int rootType, int leafType, WC_RNG* rng)
{
    EXPECT_DECLS;
    wc_CompositeKey* root = NULL;
    wc_CompositeKey* leaf = NULL;
    int sigType = (int)wc_CompositeTypeToOid(rootType);
#ifdef TEST_COMP_CHAIN_MLDSA
    wc_MlDsaKey mldsa;
#endif
#ifdef TEST_COMP_CHAIN_ECC
    ecc_key ecc;
#endif

    ExpectNotNull(root = test_comp_new(rootType));
    ExpectIntEQ(test_comp_make(root, rootType, rng), 0);
    ExpectNotNull(leaf = test_comp_new(leafType));
    ExpectIntEQ(test_comp_make(leaf, leafType, rng), 0);
    ExpectIntEQ(test_comp_chain(COMPOSITE_TYPE, root, sigType, COMPOSITE_TYPE,
        leaf, rng), TEST_SUCCESS);
#ifdef TEST_COMP_CHAIN_MLDSA
    ExpectIntEQ(wc_MlDsaKey_Init(&mldsa, NULL, INVALID_DEVID), 0);
    ExpectIntEQ(wc_MlDsaKey_SetParams(&mldsa, WC_ML_DSA_87), 0);
    ExpectIntEQ(wc_MlDsaKey_MakeKey(&mldsa, rng), 0);
    ExpectIntEQ(test_comp_chain(COMPOSITE_TYPE, root, sigType, ML_DSA_87_TYPE,
        &mldsa, rng), TEST_SUCCESS);
    ExpectIntEQ(test_comp_chain(ML_DSA_87_TYPE, &mldsa, CTC_ML_DSA_87,
        COMPOSITE_TYPE, leaf, rng), TEST_SUCCESS);
    wc_MlDsaKey_Free(&mldsa);
#endif
#ifdef TEST_COMP_CHAIN_ECC
    ExpectIntEQ(wc_ecc_init(&ecc), 0);
    ExpectIntEQ(wc_ecc_make_key(rng, 32, &ecc), 0);
    ExpectIntEQ(test_comp_chain(ECC_TYPE, &ecc, CTC_SHA256wECDSA,
        COMPOSITE_TYPE, leaf, rng), TEST_SUCCESS);
    wc_ecc_free(&ecc);
#endif

    test_comp_delete(leaf);
    test_comp_delete(root);
    return EXPECT_RESULT();
}
#endif /* TEST_COMP_CERTGEN */

int test_wc_composite_certgen(void)
{
    EXPECT_DECLS;
#ifdef TEST_COMP_CERTGEN
    WC_RNG rng;
    int first = WC_COMPOSITE_NONE;
    int last = WC_COMPOSITE_NONE;
    int type;

    XMEMSET(&rng, 0, sizeof(rng));
    ExpectIntEQ(wc_InitRng(&rng), 0);
    for (type = wc_CompositeTypeNext(WC_COMPOSITE_NONE);
            type != WC_COMPOSITE_NONE; type = wc_CompositeTypeNext(type)) {
        if (test_comp_can_make(type)) {
            ExpectIntEQ(test_comp_certgen_row(type, &rng), TEST_SUCCESS);
            if (first == WC_COMPOSITE_NONE) {
                first = type;
            }
            last = type;
        }
    }
    if (first != WC_COMPOSITE_NONE) {
        ExpectIntEQ(test_comp_chains(first, last, &rng), TEST_SUCCESS);
    }
    wc_FreeRng(&rng);
#endif
    return EXPECT_RESULT();
}

#if defined(TEST_COMP_CERTGEN) && \
    defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    defined(WC_COMPOSITE_HAVE_MLDSA65_ECDSA_P256_SHA512) && \
    (defined(HAVE_ECC384) || defined(HAVE_ALL_CURVES)) && \
    (ECC_MIN_KEY_SZ <= 384) && defined(TEST_COMP_CHAIN_ECC) && \
    defined(WOLFSSL_DER_TO_PEM)
    #define TEST_COMP_TLS_CHAIN

/* Append der to pem as a PEM certificate. */
static int test_comp_add_pem(byte* pem, int* pemSz, const byte* der,
    int derSz)
{
    int ret = wc_DerToPem(der, (word32)derSz, pem + *pemSz,
        (word32)(3 * TEST_COMP_CERT_SZ - *pemSz), CERT_TYPE);

    if (ret > 0) {
        *pemSz += ret;
        ret = 0;
    }
    return ret;
}
#endif

/* A composite intermediate with a P-256 component fails a 264-bit client ECC
 * minimum, while the P-384 leaf passes it. Its ML-DSA part is held to the
 * ML-DSA minimum, and a negative minimum accepts no key. */
int test_wc_composite_tls_chain(void)
{
    EXPECT_DECLS;
#ifdef TEST_COMP_TLS_CHAIN
    const int type = WC_COMPOSITE_MLDSA65_ECDSA_P256_SHA512;
    const int sigType = (int)wc_CompositeTypeToOid(type);
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    wc_CompositeKey* rootKey = NULL;
    wc_CompositeKey* caKey = NULL;
    wc_CompositeInfo info;
    ecc_key leafKey;
    WC_RNG rng;
    byte* root = NULL;
    byte* ca = NULL;
    byte* leaf = NULL;
    byte* pem = NULL;
    int rootSz = 0;
    int caSz = 0;
    int leafSz = 0;
    int pemSz = 0;
    int keySz = 0;
    int i;

    XMEMSET(&rng, 0, sizeof(rng));
    XMEMSET(&leafKey, 0, sizeof(leafKey));
    XMEMSET(&info, 0, sizeof(info));
    ExpectIntEQ(wc_CompositeTypeGetInfo(type, &info), 0);
    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectNotNull(rootKey = test_comp_new(type));
    ExpectIntEQ(test_comp_make(rootKey, type, &rng), 0);
    ExpectNotNull(caKey = test_comp_new(type));
    ExpectIntEQ(test_comp_make(caKey, type, &rng), 0);
    ExpectIntEQ(wc_ecc_init(&leafKey), 0);
    ExpectIntEQ(wc_ecc_make_key(&rng, 48, &leafKey), 0);
    ExpectNotNull(root = (byte*)XMALLOC(TEST_COMP_CERT_SZ, NULL,
        DYNAMIC_TYPE_TMP_BUFFER));
    ExpectNotNull(ca = (byte*)XMALLOC(TEST_COMP_CERT_SZ, NULL,
        DYNAMIC_TYPE_TMP_BUFFER));
    ExpectNotNull(leaf = (byte*)XMALLOC(TEST_COMP_CERT_SZ, NULL,
        DYNAMIC_TYPE_TMP_BUFFER));
    ExpectNotNull(pem = (byte*)XMALLOC(3 * TEST_COMP_CERT_SZ, NULL,
        DYNAMIC_TYPE_TMP_BUFFER));
    ExpectIntGT(rootSz = test_comp_issue(root, "tls root", 1, COMPOSITE_TYPE,
        rootKey, NULL, 0, COMPOSITE_TYPE, rootKey, sigType, &rng), 0);
    ExpectIntGT(caSz = test_comp_issue(ca, "tls ca", 1, COMPOSITE_TYPE, caKey,
        root, rootSz, COMPOSITE_TYPE, rootKey, sigType, &rng), 0);
    ExpectIntGT(leafSz = test_comp_issue(leaf, "tls leaf", 0, ECC_TYPE,
        &leafKey, ca, caSz, COMPOSITE_TYPE, caKey, sigType, &rng), 0);
    ExpectIntEQ(test_comp_add_pem(pem, &pemSz, leaf, leafSz), 0);
    ExpectIntEQ(test_comp_add_pem(pem, &pemSz, ca, caSz), 0);
    /* The leaf key DER reuses the leaf buffer. */
    ExpectIntGT(keySz = wc_EccKeyToDer(&leafKey, leaf, TEST_COMP_CERT_SZ), 0);

    for (i = 0; i < 5; i++) {
        XMEMSET(&test_ctx, 0, sizeof(test_ctx));
        ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, NULL, NULL,
            wolfSSLv23_client_method, wolfSSLv23_server_method), 0);
        ExpectIntEQ(wolfSSL_CTX_use_certificate_chain_buffer(ctx_s, pem,
            pemSz), WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_CTX_use_PrivateKey_buffer(ctx_s, leaf, keySz,
            WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_CTX_load_verify_buffer(ctx_c, root, rootSz,
            WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);
        wolfSSL_CTX_set_verify(ctx_c, WOLFSSL_VERIFY_PEER, NULL);
        /* Raised after the root loads, so only the peer chain sees it. */
        if (i == 1) {
            ExpectIntEQ(wolfSSL_CTX_SetMinEccKey_Sz(ctx_c, 264),
                WOLFSSL_SUCCESS);
        }
        if ((i == 2) && (ctx_c != NULL)) {
            ctx_c->minEccKeySz = -1;
        }
        if ((i > 2) && (ctx_c != NULL)) {
            ctx_c->minMlDsaKeySz = (i == 3) ? (short)(info.firstKeySz + 1) : -1;
        }
        ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c,
            &ssl_s, wolfSSLv23_client_method, wolfSSLv23_server_method), 0);
        ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL),
            (i == 0) ? 0 : -1);
        if (i > 0) {
            ExpectIntEQ(wolfSSL_get_error(ssl_c, WOLFSSL_FATAL_ERROR),
                (i < 3) ? WC_NO_ERR_TRACE(ECC_KEY_SIZE_E) :
                WC_NO_ERR_TRACE(MLDSA_KEY_SIZE_E));
        }
        wolfSSL_free(ssl_c);
        wolfSSL_free(ssl_s);
        wolfSSL_CTX_free(ctx_c);
        wolfSSL_CTX_free(ctx_s);
        ssl_c = NULL;
        ssl_s = NULL;
        ctx_c = NULL;
        ctx_s = NULL;
    }

    XFREE(pem, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(leaf, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(ca, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(root, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    wc_ecc_free(&leafKey);
    test_comp_delete(caKey);
    test_comp_delete(rootKey);
    wc_FreeRng(&rng);
#endif
    return EXPECT_RESULT();
}

#if defined(TEST_COMP_CERTGEN) && defined(HAVE_OCSP_RESPONDER) && \
    defined(HAVE_PKCS8)
    #define TEST_COMP_OCSP

/* Write a GOOD response for leaf, signed by the responder. */
static int test_comp_ocsp_resp(OcspResponder* responder, const byte* root,
    int rootSz, DecodedCert* leaf, byte* resp, word32* respSz)
{
    EXPECT_DECLS;
    DecodedCert dc;
    OcspRequest* req = NULL;
    byte reqBuf[1024];
    int reqSz = 0;
    char subject[WC_ASN_NAME_MAX];
    word32 subjectSz = sizeof(subject);
    byte serial[EXTERNAL_SERIAL_SIZE];
    word32 serialSz = sizeof(serial);

    wc_InitDecodedCert(&dc, root, (word32)rootSz, NULL);
    ExpectIntEQ(wc_ParseCert(&dc, CERT_TYPE, NO_VERIFY, NULL), 0);
    ExpectIntEQ(wc_GetDecodedCertSubject(&dc, subject, &subjectSz), 0);
    ExpectIntEQ(wc_GetDecodedCertSerial(leaf, serial, &serialSz), 0);
    ExpectNotNull(req = wc_OcspRequest_new(NULL));
    ExpectIntEQ(wc_InitOcspRequest(req, leaf, 0, NULL), 0);
    ExpectIntGT(reqSz = wc_EncodeOcspRequest(req, reqBuf, sizeof(reqBuf)),
        0);
    ExpectIntEQ(wc_OcspResponder_SetCertStatus(responder, subject, subjectSz,
        serial, serialSz, CERT_GOOD, 0, WC_CRL_REASON_UNSPECIFIED, 3600), 0);
    ExpectIntEQ(wc_OcspResponder_WriteResponse(responder, reqBuf,
        (word32)reqSz, resp, respSz), 0);
    wc_OcspRequest_free(req);
    wc_FreeDecodedCert(&dc);
    return EXPECT_RESULT();
}

#if !defined(NO_FILESYSTEM) && defined(WOLFSSL_HAVE_MLDSA) && \
    !defined(WOLFSSL_MLDSA_NO_SIGN) && !defined(WOLFSSL_MLDSA_NO_VERIFY) && \
    !defined(WOLFSSL_MLDSA_NO_ASN1)
    #define TEST_COMP_OCSP_MLDSA

/* A self-signed ML-DSA CA signs a GOOD response for itself that verifies. */
WC_MAYBE_UNUSED static int test_comp_ocsp_mldsa(const char* certFile,
    const char* keyFile)
{
    EXPECT_DECLS;
    WOLFSSL_CERT_MANAGER* cm = NULL;
    WOLFSSL_OCSP* ocsp = NULL;
    OcspResponder* responder = NULL;
    DecodedCert dc;
    byte* cert = NULL;
    byte* key = NULL;
    byte* resp = NULL;
    size_t certSz = 0;
    size_t keySz = 0;
    word32 respSz = TEST_COMP_CERT_SZ;

    XMEMSET(&dc, 0, sizeof(dc));
    ExpectIntEQ(load_file(certFile, &cert, &certSz), 0);
    ExpectIntEQ(load_file(keyFile, &key, &keySz), 0);
    ExpectNotNull(resp = (byte*)XMALLOC(TEST_COMP_CERT_SZ, NULL,
        DYNAMIC_TYPE_TMP_BUFFER));
    ExpectNotNull(cm = wolfSSL_CertManagerNew());
    ExpectIntEQ(wolfSSL_CertManagerLoadCABuffer(cm, cert, (long)certSz,
        WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);
    wc_InitDecodedCert(&dc, cert, (word32)certSz, NULL);
    ExpectIntEQ(wc_ParseCert(&dc, CERT_TYPE, VERIFY, cm), 0);
    ExpectNotNull(responder = wc_OcspResponder_new(NULL, 0));
    ExpectIntEQ(wc_OcspResponder_AddSigner(responder, cert, (word32)certSz,
        key, (word32)keySz, NULL, 0), 0);
    ExpectIntEQ(test_comp_ocsp_resp(responder, cert, (int)certSz, &dc, resp,
        &respSz), TEST_SUCCESS);
    ExpectNotNull(ocsp = wc_NewOCSP(cm));
    ExpectIntEQ(wc_CheckCertOcspResponse(ocsp, &dc, resp, respSz, NULL), 0);

    wc_FreeOCSP(ocsp);
    wc_OcspResponder_free(responder);
    wc_FreeDecodedCert(&dc);
    wolfSSL_CertManagerFree(cm);
    XFREE(resp, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(key, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(cert, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    return EXPECT_RESULT();
}
#endif
#endif

/* A composite CA signs OCSP responses that verify, and only its own key is
 * accepted as the signer. ML-DSA-65 and ML-DSA-87 CAs sign them too. */
int test_wc_composite_ocsp(void)
{
    EXPECT_DECLS;
#ifdef TEST_COMP_OCSP
    int type = wc_CompositeTypeNext(WC_COMPOSITE_NONE);
    int other = wc_CompositeTypeNext(type);
    int sigType = (int)wc_CompositeTypeToOid(type);
    wc_CompositeKey* rootKey = NULL;
    wc_CompositeKey* leafKey = NULL;
    wc_CompositeKey* otherKey = NULL;
    WOLFSSL_CERT_MANAGER* cm = NULL;
    WOLFSSL_OCSP* ocsp = NULL;
    OcspResponder* responder = NULL;
    DecodedCert leaf;
    WC_RNG rng;
    byte* root = NULL;
    byte* leafDer = NULL;
    byte* key = NULL;
    byte* resp = NULL;
    word32 respSz = TEST_COMP_CERT_SZ;
    int rootSz = 0;
    int leafSz = 0;
    int keySz = 0;

    XMEMSET(&rng, 0, sizeof(rng));
    XMEMSET(&leaf, 0, sizeof(leaf));
    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectNotNull(rootKey = test_comp_new(type));
    ExpectIntEQ(test_comp_make(rootKey, type, &rng), 0);
    ExpectNotNull(leafKey = test_comp_new(type));
    ExpectIntEQ(test_comp_make(leafKey, type, &rng), 0);
    ExpectNotNull(root = (byte*)XMALLOC(TEST_COMP_CERT_SZ, NULL,
        DYNAMIC_TYPE_TMP_BUFFER));
    ExpectNotNull(leafDer = (byte*)XMALLOC(TEST_COMP_CERT_SZ, NULL,
        DYNAMIC_TYPE_TMP_BUFFER));
    ExpectNotNull(key = (byte*)XMALLOC(TEST_COMP_BUF_SZ, NULL,
        DYNAMIC_TYPE_TMP_BUFFER));
    ExpectNotNull(resp = (byte*)XMALLOC(TEST_COMP_CERT_SZ, NULL,
        DYNAMIC_TYPE_TMP_BUFFER));
    ExpectIntGT(rootSz = test_comp_issue(root, "ocsp root", 1,
        COMPOSITE_TYPE, rootKey, NULL, 0, COMPOSITE_TYPE, rootKey, sigType,
        &rng), 0);
    ExpectIntGT(leafSz = test_comp_issue(leafDer, "ocsp leaf", 0,
        COMPOSITE_TYPE, leafKey, root, rootSz, COMPOSITE_TYPE, rootKey,
        sigType, &rng), 0);
    ExpectNotNull(cm = wolfSSL_CertManagerNew());
    ExpectIntEQ(wolfSSL_CertManagerLoadCABuffer(cm, root, rootSz,
        WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);
    wc_InitDecodedCert(&leaf, leafDer, (word32)leafSz, NULL);
    ExpectIntEQ(wc_ParseCert(&leaf, CERT_TYPE, VERIFY, cm), 0);
    ExpectNotNull(responder = wc_OcspResponder_new(NULL, 0));

    /* Another key of the same type does not pair with the root. */
    ExpectIntGT(keySz = wc_CompositeKey_PrivateKeyToDer(leafKey, key,
        TEST_COMP_BUF_SZ), 0);
    ExpectIntEQ(wc_OcspResponder_AddSigner(responder, root, (word32)rootSz,
        key, (word32)keySz, NULL, 0), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    /* A key of another type does not decode as the root's type. */
    if (other != WC_COMPOSITE_NONE) {
        ExpectNotNull(otherKey = test_comp_new(other));
        ExpectIntEQ(test_comp_make(otherKey, other, &rng), 0);
        ExpectIntGT(keySz = wc_CompositeKey_PrivateKeyToDer(otherKey, key,
            TEST_COMP_BUF_SZ), 0);
        ExpectIntEQ(wc_OcspResponder_AddSigner(responder, root,
            (word32)rootSz, key, (word32)keySz, NULL, 0),
            WC_NO_ERR_TRACE(ASN_PARSE_E));
    }

    ExpectIntGT(keySz = wc_CompositeKey_PrivateKeyToDer(rootKey, key,
        TEST_COMP_BUF_SZ), 0);
    ExpectIntEQ(wc_OcspResponder_AddSigner(responder, root, (word32)rootSz,
        key, (word32)keySz, NULL, 0), 0);
    ExpectIntEQ(test_comp_ocsp_resp(responder, root, rootSz, &leaf, resp,
        &respSz), TEST_SUCCESS);
    ExpectNotNull(ocsp = wc_NewOCSP(cm));
    ExpectIntEQ(wc_CheckCertOcspResponse(ocsp, &leaf, resp, respSz, NULL), 0);
    /* The signature is the last item of the response. */
    if (EXPECT_SUCCESS()) {
        resp[respSz - 1] ^= 0x01;
    }
    ExpectIntEQ(wc_CheckCertOcspResponse(ocsp, &leaf, resp, respSz, NULL),
        WC_NO_ERR_TRACE(OCSP_LOOKUP_FAIL));
#ifdef TEST_COMP_OCSP_MLDSA
#ifndef WOLFSSL_NO_ML_DSA_65
    ExpectIntEQ(test_comp_ocsp_mldsa("./certs/mldsa/mldsa65-cert.der",
        "./certs/mldsa/mldsa65-key.der"), TEST_SUCCESS);
#endif
#ifndef WOLFSSL_NO_ML_DSA_87
    ExpectIntEQ(test_comp_ocsp_mldsa("./certs/mldsa/mldsa87-cert.der",
        "./certs/mldsa/mldsa87-key.der"), TEST_SUCCESS);
#endif
#endif

    wc_FreeOCSP(ocsp);
    wc_OcspResponder_free(responder);
    wc_FreeDecodedCert(&leaf);
    wolfSSL_CertManagerFree(cm);
    XFREE(resp, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(key, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(leafDer, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(root, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    test_comp_delete(otherKey);
    test_comp_delete(leafKey);
    test_comp_delete(rootKey);
    wc_FreeRng(&rng);
#endif
    return EXPECT_RESULT();
}

/* A pending sign or verify resumes without signing ML-DSA again, and refuses
 * a call that does not repeat it. */
int test_wc_composite_async_resume(void)
{
    EXPECT_DECLS;
#ifdef TEST_COMP_ASYNC
    static const byte msg[] = "composite";
    static const byte other[] = "another";
    wc_CompositeKey* key = NULL;
    test_comp_pend pend;
    WC_RNG rng;
    byte* sig = NULL;
    byte* copy = NULL;
#ifdef TEST_COMP_CERTGEN
    byte* cert = NULL;
    int certSz = 0;
#endif
    word32 sigSz = 0;
    word32 sz = 0;
    int devId = INVALID_DEVID;
    int res = 0;
    int ret = 0;

    XMEMSET(&rng, 0, sizeof(rng));
    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectIntEQ(test_comp_async_open(&devId, 0, &pend), 0);
    pend.keygen = 1;
    ExpectNotNull(sig = (byte*)XMALLOC(TEST_COMP_BUF_SZ, NULL,
        DYNAMIC_TYPE_TMP_BUFFER));
    ExpectNotNull(copy = (byte*)XMALLOC(TEST_COMP_BUF_SZ, NULL,
        DYNAMIC_TYPE_TMP_BUFFER));
#ifdef TEST_COMP_CERTGEN
    ExpectNotNull(cert = (byte*)XMALLOC(TEST_COMP_CERT_SZ, NULL,
        DYNAMIC_TYPE_TMP_BUFFER));
#endif
    ExpectNotNull(key = (wc_CompositeKey*)XMALLOC(sizeof(*key), NULL,
        DYNAMIC_TYPE_TMP_BUFFER));
    ExpectIntEQ(wc_CompositeKey_Init(key, NULL, devId), 0);
    ExpectIntEQ(wc_CompositeKey_SetType(key,
        WC_COMPOSITE_MLDSA65_ECDSA_P256_SHA512), 0);
    ExpectIntEQ(wc_CompositeKey_MakeKey(key, &rng), 0);
#ifdef TEST_COMP_ASYNC_CB
    ExpectIntEQ(pend.pended, 1);
#endif
    ExpectIntEQ(wc_CompositeKey_GetSigLen(key, &sigSz), 0);

    /* ECDSA pends after ML-DSA signed: another message or a verify is busy,
     * and a call failing its size check leaves the pending one alone. */
    ExpectIntEQ(wc_CompositeKey_Sign(key, NULL, 0, sig, &sigSz, msg,
        sizeof(msg), &rng), WC_NO_ERR_TRACE(WC_PENDING_E));
    if (EXPECT_SUCCESS()) {
        XMEMCPY(copy, sig, ML_DSA_LEVEL3_SIG_SIZE);
    }
    sz = sigSz;
    ExpectIntEQ(wc_CompositeKey_Sign(key, NULL, 0, sig, &sz, other,
        sizeof(other), &rng), WC_NO_ERR_TRACE(BUSY_E));
    ExpectIntEQ(wc_CompositeKey_Verify(key, sig, sigSz, NULL, 0, msg,
        sizeof(msg), &res), WC_NO_ERR_TRACE(BUSY_E));
    sz = ML_DSA_LEVEL3_SIG_SIZE;
    ExpectIntEQ(wc_CompositeKey_Sign(key, NULL, 0, sig, &sz, msg,
        sizeof(msg), &rng), WC_NO_ERR_TRACE(BUFFER_E));
    ExpectIntEQ(wc_CompositeKey_Verify(key, sig, ML_DSA_LEVEL3_SIG_SIZE, NULL,
        0, msg, sizeof(msg), &res), WC_NO_ERR_TRACE(SIG_VERIFY_E));
    ExpectIntEQ(test_comp_async_wait(key, WC_PENDING_E), 0);
    ExpectIntEQ(wc_CompositeKey_Sign(key, NULL, 0, sig, &sigSz, msg,
        sizeof(msg), &rng), 0);
    ExpectBufEQ(sig, copy, ML_DSA_LEVEL3_SIG_SIZE);

    /* A pending verify refuses another signature buffer or length. */
    if (EXPECT_SUCCESS()) {
        XMEMCPY(copy, sig, sigSz);
    }
    ExpectIntEQ(wc_CompositeKey_Verify(key, sig, sigSz, NULL, 0, msg,
        sizeof(msg), &res), WC_NO_ERR_TRACE(WC_PENDING_E));
    ExpectIntEQ(wc_CompositeKey_Verify(key, copy, sigSz, NULL, 0, msg,
        sizeof(msg), &res), WC_NO_ERR_TRACE(BUSY_E));
    ExpectIntEQ(wc_CompositeKey_Verify(key, sig, sigSz - 1, NULL, 0, msg,
        sizeof(msg), &res), WC_NO_ERR_TRACE(BUSY_E));
    ExpectIntEQ(res, 0);
    ExpectIntEQ(test_comp_async_wait(key, WC_PENDING_E), 0);
    ExpectIntEQ(wc_CompositeKey_Verify(key, sig, sigSz, NULL, 0, msg,
        sizeof(msg), &res), 0);
    ExpectIntEQ(res, 1);

    /* A bad ECDSA half still fails after it pended. */
    if (EXPECT_SUCCESS()) {
        sig[sigSz - 1] ^= 0x80;
    }
    res = 1;
    ret = test_comp_async_verify(key, sig, sigSz, msg, sizeof(msg), &res);
    ExpectIntNE(ret, WC_NO_ERR_TRACE(WC_PENDING_E));
    ExpectIntLE(ret, 0);
    ExpectIntEQ(res, 0);
#ifdef TEST_COMP_ASYNC_CB
    ExpectIntEQ(pend.changed, 0);
#endif

    /* MakeKey abandons a pending sign; the new key signs and verifies. */
    sz = TEST_COMP_BUF_SZ;
    ExpectIntEQ(wc_CompositeKey_Sign(key, NULL, 0, sig, &sz, msg,
        sizeof(msg), &rng), WC_NO_ERR_TRACE(WC_PENDING_E));
#ifdef TEST_COMP_ASYNC_CB
    pend.busy = 0;
#endif
    ExpectIntEQ(wc_CompositeKey_MakeKey(key, &rng), 0);
    sigSz = TEST_COMP_BUF_SZ;
    ExpectIntEQ(test_comp_async_sign(key, sig, &sigSz, msg, sizeof(msg),
        &rng), 0);
    res = 0;
    ExpectIntEQ(test_comp_async_verify(key, sig, sigSz, msg, sizeof(msg),
        &res), 0);
    ExpectIntEQ(res, 1);
#ifdef TEST_COMP_CERTGEN
    /* Cert signing finishes a pending component itself; the cert verifies. */
    ExpectIntGT(certSz = test_comp_issue(cert, "async", 1, COMPOSITE_TYPE, key,
        NULL, 0, COMPOSITE_TYPE, key, (int)wc_CompositeTypeToOid(
        WC_COMPOSITE_MLDSA65_ECDSA_P256_SHA512), &rng), 0);
    ExpectIntEQ(test_comp_cm_verify(cert, (word32)certSz, cert,
        (word32)certSz), WOLFSSL_SUCCESS);
#endif
#ifdef TEST_COMP_ASYNC_CB
    ExpectIntEQ(pend.changed, 0);
#endif

    test_comp_delete(key);
#ifdef TEST_COMP_CERTGEN
    XFREE(cert, NULL, DYNAMIC_TYPE_TMP_BUFFER);
#endif
    XFREE(copy, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(sig, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    test_comp_async_close(&devId);
    wc_FreeRng(&rng);
#endif
    return EXPECT_RESULT();
}

#if defined(TEST_COMP_CERTGEN) && defined(HAVE_PKCS8) && \
    defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_TLS13)
    #define TEST_COMP_TLS13

typedef struct test_comp_tls {
    const byte* cert;   /* server's, and the client's with mutual auth */
    int certSz;
    const byte* key;
    int keySz;
    const byte* ca;     /* issuer of cert, trusted by both sides */
    int caSz;
    const byte* cliCert; /* with mutual auth, the client's if not cert */
    int cliCertSz;
    const byte* cliKey;
    int cliKeySz;
    const byte* cliCa;   /* issuer of cliCert */
    int cliCaSz;
    const char* sigalgs;
    const char* serverSigalgs; /* also the CertificateRequest's list */
    const char* certSigalgs;   /* client's signature_algorithms_cert */
    method_provider clientMethod;
    method_provider serverMethod; /* NULL for wolfSSLv23_server_method */
    int mutual;
    int pha;            /* with mutual, the client authenticates afterwards */
    int hsRet;
    int phaRet;         /* the server's read after the client's answer */
    int phaErr;         /* and its error */
    int phaCliRet;      /* the client's read that answers the request */
    int clientErr;
    byte clientAlert;   /* last alert the client received */
    byte clientPeerSigAlgo;
    byte serverPeerSigAlgo;
    int nidRet;
    int nid;
    int setDevId;
    int devId[2];       /* the client's and the server's */
    const byte* keyId;  /* server key held by devId[1] under this id */
    int keyIdSz;
    int checkRet;       /* wolfSSL_CTX_check_private_key with keyId */
} test_comp_tls;

/* A root and a leaf it issues, sharing one key, and that key as PKCS #8. */
static int test_comp_cred(int type, WC_RNG* rng, byte* ca, int* caSz,
    byte* cert, int* certSz, byte* key, int* keySz)
{
    EXPECT_DECLS;
    wc_CompositeKey* k = NULL;
    int sigType = (int)wc_CompositeTypeToOid(type);

    ExpectNotNull(k = test_comp_new(type));
    ExpectIntEQ(test_comp_make(k, type, rng), 0);
    ExpectIntGT(*caSz = test_comp_issue(ca, "tls13 root", 1, COMPOSITE_TYPE,
        k, NULL, 0, COMPOSITE_TYPE, k, sigType, rng), 0);
    ExpectIntGT(*certSz = test_comp_issue(cert, "tls13 leaf", 0,
        COMPOSITE_TYPE, k, ca, *caSz, COMPOSITE_TYPE, k, sigType, rng), 0);
    ExpectIntGT(*keySz = wc_CompositeKey_PrivateKeyToDer(k, key,
        TEST_COMP_BUF_SZ), 0);
    test_comp_delete(k);
    return EXPECT_RESULT();
}

static int test_comp_tls_handshake(test_comp_tls* t)
{
    EXPECT_DECLS;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    WOLFSSL_ALERT_HISTORY alerts;
    method_provider serverMethod = (t->serverMethod != NULL) ?
        t->serverMethod : wolfSSLv23_server_method;
#ifdef OPENSSL_EXTRA
    int nid = 0;
#endif

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    XMEMSET(&alerts, 0, sizeof(alerts));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, NULL, NULL,
        t->clientMethod, serverMethod), 0);
    ExpectIntEQ(wolfSSL_CTX_use_certificate_buffer(ctx_s, t->cert, t->certSz,
        WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);
#if defined(WOLF_PRIVATE_KEY_ID) && !defined(NO_CHECK_PRIVATE_KEY)
    if (t->keyId != NULL) {
        ExpectIntEQ(wolfSSL_CTX_use_PrivateKey_Id(ctx_s, t->keyId, t->keyIdSz,
            t->devId[1]), WOLFSSL_SUCCESS);
        t->checkRet = wolfSSL_CTX_check_private_key(ctx_s);
    }
    else
#endif
    {
        ExpectIntEQ(wolfSSL_CTX_use_PrivateKey_buffer(ctx_s, t->key, t->keySz,
            WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);
    }
    ExpectIntEQ(wolfSSL_CTX_load_verify_buffer(ctx_c, t->ca, t->caSz,
        WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);
    wolfSSL_CTX_set_verify(ctx_c, WOLFSSL_VERIFY_PEER, NULL);
    if (t->mutual && (t->cliCert == NULL)) {
        t->cliCert = t->cert;
        t->cliCertSz = t->certSz;
        t->cliKey = t->key;
        t->cliKeySz = t->keySz;
        t->cliCa = t->ca;
        t->cliCaSz = t->caSz;
    }
    if (t->mutual) {
        ExpectIntEQ(wolfSSL_CTX_use_certificate_buffer(ctx_c, t->cliCert,
            t->cliCertSz, WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_CTX_use_PrivateKey_buffer(ctx_c, t->cliKey,
            t->cliKeySz, WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_CTX_load_verify_buffer(ctx_s, t->cliCa,
            t->cliCaSz, WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);
        if (!t->pha) {
            wolfSSL_CTX_set_verify(ctx_s, WOLFSSL_VERIFY_PEER |
                WOLFSSL_VERIFY_FAIL_IF_NO_PEER_CERT, NULL);
        }
    }
    if (t->setDevId) {
        ExpectIntEQ(wolfSSL_CTX_SetDevId(ctx_c, t->devId[0]), WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_CTX_SetDevId(ctx_s, t->devId[1]), WOLFSSL_SUCCESS);
    }
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        t->clientMethod, serverMethod), 0);
#ifdef OPENSSL_EXTRA
    if (t->sigalgs != NULL) {
        ExpectIntEQ(wolfSSL_set1_sigalgs_list(ssl_c, t->sigalgs),
            WOLFSSL_SUCCESS);
    }
    if (t->serverSigalgs != NULL) {
        ExpectIntEQ(wolfSSL_set1_sigalgs_list(ssl_s, t->serverSigalgs),
            WOLFSSL_SUCCESS);
    }
    if (t->certSigalgs != NULL) {
        ExpectIntEQ(wolfSSL_set1_sigalgs_cert_list(ssl_c, t->certSigalgs),
            WOLFSSL_SUCCESS);
    }
#endif
#ifdef WOLFSSL_POST_HANDSHAKE_AUTH
    if (t->pha) {
        ExpectIntEQ(wolfSSL_allow_post_handshake_auth(ssl_c), 0);
    }
#endif
    if (EXPECT_SUCCESS()) {
        t->hsRet = test_memio_do_handshake(ssl_c, ssl_s,
            t->setDevId ? 100 : 10, NULL);
        t->clientErr = wolfSSL_get_error(ssl_c, WOLFSSL_FATAL_ERROR);
        if ((t->hsRet != 0) && (t->clientErr == WOLFSSL_ERROR_WANT_READ)) {
            /* Let the client read what the server sent last. */
            (void)wolfSSL_connect(ssl_c);
            t->clientErr = wolfSSL_get_error(ssl_c, WOLFSSL_FATAL_ERROR);
        }
        if (wolfSSL_get_alert_history(ssl_c, &alerts) == WOLFSSL_SUCCESS) {
            t->clientAlert = (byte)alerts.last_rx.code;
        }
        t->clientPeerSigAlgo = ssl_c->options.peerSigAlgo;
        t->serverPeerSigAlgo = ssl_s->options.peerSigAlgo;
    #ifdef OPENSSL_EXTRA
        t->nidRet = wolfSSL_get_peer_signature_type_nid(ssl_c, &nid);
        t->nid = nid;
    #endif
    }
#ifdef WOLFSSL_POST_HANDSHAKE_AUTH
    if (t->pha && EXPECT_SUCCESS() && (t->hsRet == 0)) {
        byte b = 0;

        wolfSSL_set_verify(ssl_s, WOLFSSL_VERIFY_PEER |
            WOLFSSL_VERIFY_FAIL_IF_NO_PEER_CERT, NULL);
        ExpectIntEQ(wolfSSL_request_certificate(ssl_s), WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_write(ssl_s, &b, 1), 1);
        /* The client answers the request while reading. */
        t->phaCliRet = wolfSSL_read(ssl_c, &b, 1);
        if (t->phaCliRet == 1) {
            ExpectIntEQ(wolfSSL_write(ssl_c, &b, 1), 1);
        }
        t->phaRet = wolfSSL_read(ssl_s, &b, 1);
        t->phaErr = wolfSSL_get_error(ssl_s, t->phaRet);
        t->serverPeerSigAlgo = ssl_s->options.peerSigAlgo;
    }
#endif
    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    return EXPECT_RESULT();
}

/* Next compiled type after type that TLS may sign with, or NONE. */
static int test_comp_tls_next(int type)
{
    int certOnly = 1;

    do {
        type = wc_CompositeTypeNext(type);
    } while ((type != WC_COMPOSITE_NONE) &&
        ((wc_CompositeTypeGetTlsScheme(type, NULL, &certOnly) != 0) ||
         certOnly));
    return type;
}

/* The type TLS may sign with that has the largest signature, or NONE. */
WC_MAYBE_UNUSED static int test_comp_tls_largest(void)
{
    wc_CompositeInfo info;
    word32 maxSz = 0;
    int best = WC_COMPOSITE_NONE;
    int type;

    for (type = test_comp_tls_next(WC_COMPOSITE_NONE);
            type != WC_COMPOSITE_NONE; type = test_comp_tls_next(type)) {
        if ((wc_CompositeTypeGetInfo(type, &info) == 0) &&
                (info.maxSigSz > maxSz)) {
            maxSz = info.maxSigSz;
            best = type;
        }
    }
    return best;
}

/* test_comp_cred into buffers it allocates. */
WC_MAYBE_UNUSED static int test_comp_cred_alloc(int type, WC_RNG* rng,
    byte** ca, int* caSz, byte** cert, int* certSz, byte** key, int* keySz)
{
    EXPECT_DECLS;

    ExpectIntNE(type, WC_COMPOSITE_NONE);
    ExpectNotNull(*ca = (byte*)XMALLOC(TEST_COMP_CERT_SZ, NULL,
        DYNAMIC_TYPE_TMP_BUFFER));
    ExpectNotNull(*cert = (byte*)XMALLOC(TEST_COMP_CERT_SZ, NULL,
        DYNAMIC_TYPE_TMP_BUFFER));
    ExpectNotNull(*key = (byte*)XMALLOC(TEST_COMP_BUF_SZ, NULL,
        DYNAMIC_TYPE_TMP_BUFFER));
    ExpectIntEQ(test_comp_cred(type, rng, *ca, caSz, *cert, certSz, *key,
        keySz), TEST_SUCCESS);
    return EXPECT_RESULT();
}

#if !defined(NO_FILESYSTEM) && defined(WOLFSSL_HAVE_MLDSA) && \
    !defined(WOLFSSL_MLDSA_NO_SIGN) && !defined(WOLFSSL_MLDSA_NO_VERIFY) && \
    !defined(WOLFSSL_MLDSA_NO_ASN1)
    #define TEST_COMP_TLS_MLDSA

/* A self-signed ML-DSA server authenticates with TLS 1.3 only, passing over
 * a first client scheme of another level when sigalgs names one. */
WC_MAYBE_UNUSED static int test_comp_tls_mldsa(const char* certFile,
    const char* keyFile,
    const char* sigalgs)
{
    EXPECT_DECLS;
    test_comp_tls t;
    byte* cert = NULL;
    byte* key = NULL;
    size_t certSz = 0;
    size_t keySz = 0;

    ExpectIntEQ(load_file(certFile, &cert, &certSz), 0);
    ExpectIntEQ(load_file(keyFile, &key, &keySz), 0);
    XMEMSET(&t, 0, sizeof(t));
    t.cert = cert;
    t.certSz = (int)certSz;
    t.key = key;
    t.keySz = (int)keySz;
    t.ca = cert;
    t.caSz = (int)certSz;
    t.sigalgs = sigalgs;
    t.clientMethod = wolfSSLv23_client_method;
    ExpectIntEQ(test_comp_tls_handshake(&t), TEST_SUCCESS);
    ExpectIntEQ(t.hsRet, 0);
#ifndef WOLFSSL_NO_TLS12
    t.sigalgs = NULL;
    t.clientMethod = wolfTLSv1_2_client_method;
    ExpectIntEQ(test_comp_tls_handshake(&t), TEST_SUCCESS);
    ExpectIntEQ(t.hsRet, -1);
#endif
    XFREE(key, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(cert, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    return EXPECT_RESULT();
}
#endif

#if !defined(NO_FILESYSTEM) && !defined(WOLFSSL_NO_TLS12) && \
    defined(HAVE_ECC) && defined(HAVE_ECC_SIGN) && defined(HAVE_ECC_VERIFY)
    #define TEST_COMP_TLS12_CLIENT

/* A TLS 1.2 client cannot sign CertificateVerify with a composite key. */
static int test_comp_tls12_client(const byte* cert, int certSz,
    const byte* key, int keySz, const byte* ca, int caSz)
{
    EXPECT_DECLS;
    test_comp_tls t;
    byte* buf[3] = { NULL, NULL, NULL };
    size_t sz[3] = { 0, 0, 0 };

    ExpectIntEQ(load_file("./certs/server-ecc.der", &buf[0], &sz[0]), 0);
    ExpectIntEQ(load_file("./certs/ecc-key.der", &buf[1], &sz[1]), 0);
    ExpectIntEQ(load_file("./certs/ca-ecc-cert.der", &buf[2], &sz[2]), 0);
    XMEMSET(&t, 0, sizeof(t));
    t.cert = buf[0];
    t.certSz = (int)sz[0];
    t.key = buf[1];
    t.keySz = (int)sz[1];
    t.ca = buf[2];
    t.caSz = (int)sz[2];
    t.cliCert = cert;
    t.cliCertSz = certSz;
    t.cliKey = key;
    t.cliKeySz = keySz;
    t.cliCa = ca;
    t.cliCaSz = caSz;
    t.mutual = 1;
    t.clientMethod = wolfTLSv1_2_client_method;
    ExpectIntEQ(test_comp_tls_handshake(&t), TEST_SUCCESS);
    ExpectIntEQ(t.hsRet, -1);
    ExpectIntEQ(t.clientErr, WC_NO_ERR_TRACE(SIG_TYPE_E));
    XFREE(buf[0], NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(buf[1], NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(buf[2], NULL, DYNAMIC_TYPE_TMP_BUFFER);
    return EXPECT_RESULT();
}
#endif
#endif

/* Every compiled row authenticates both sides of a TLS 1.3 handshake with its
 * own scheme; a PKCS #1 v1.5 row's key does not load. */
int test_wc_composite_tls13(void)
{
    EXPECT_DECLS;
#ifdef TEST_COMP_TLS13
    test_comp_tls t;
    WOLFSSL_CTX* ctx = NULL;
    int certOnly = 0;
    WC_RNG rng;
    byte* ca = NULL;
    byte* cert = NULL;
    byte* key = NULL;
    int caSz = 0;
    int certSz = 0;
    int keySz = 0;
    int type;

    XMEMSET(&rng, 0, sizeof(rng));
    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectNotNull(ca = (byte*)XMALLOC(TEST_COMP_CERT_SZ, NULL,
        DYNAMIC_TYPE_TMP_BUFFER));
    ExpectNotNull(cert = (byte*)XMALLOC(TEST_COMP_CERT_SZ, NULL,
        DYNAMIC_TYPE_TMP_BUFFER));
    ExpectNotNull(key = (byte*)XMALLOC(TEST_COMP_BUF_SZ, NULL,
        DYNAMIC_TYPE_TMP_BUFFER));
    for (type = wc_CompositeTypeNext(WC_COMPOSITE_NONE);
            EXPECT_SUCCESS() && (type != WC_COMPOSITE_NONE);
            type = wc_CompositeTypeNext(type)) {
        ExpectIntEQ(wc_CompositeTypeGetTlsScheme(type, NULL, &certOnly), 0);
        ExpectIntEQ(test_comp_cred(type, &rng, ca, &caSz, cert, &certSz, key,
            &keySz), TEST_SUCCESS);
        XMEMSET(&t, 0, sizeof(t));
        t.cert = cert;
        t.certSz = certSz;
        t.key = key;
        t.keySz = keySz;
        t.ca = ca;
        t.caSz = caSz;
        t.clientMethod = wolfSSLv23_client_method;
        t.mutual = 1;
        if (certOnly) {
            ExpectNotNull(ctx = wolfSSL_CTX_new(wolfSSLv23_server_method()));
            ExpectIntEQ(wolfSSL_CTX_use_PrivateKey_buffer(ctx, key, keySz,
                WOLFSSL_FILETYPE_ASN1), WC_NO_ERR_TRACE(SIG_TYPE_E));
            wolfSSL_CTX_free(ctx);
            ctx = NULL;
        }
        else {
            ExpectIntEQ(test_comp_tls_handshake(&t), TEST_SUCCESS);
            ExpectIntEQ(t.hsRet, 0);
            ExpectIntEQ(t.clientPeerSigAlgo, COMPOSITE_SA_ALGO(type));
            ExpectIntEQ(t.serverPeerSigAlgo, COMPOSITE_SA_ALGO(type));
        }
    }
    XFREE(key, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(cert, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(ca, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    wc_FreeRng(&rng);
#endif
    return EXPECT_RESULT();
}

/* Scheme selection: advertised order, the key binding of the scheme, TLS 1.2,
 * the ML-DSA levels and the signature_algorithms list. */
int test_wc_composite_tls13_sigalgs(void)
{
    EXPECT_DECLS;
#ifdef TEST_COMP_TLS13
    int first = test_comp_tls_next(WC_COMPOSITE_NONE);
    int second = test_comp_tls_next(first);
    test_comp_tls t;
    int certOnly = 0;
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;
    const Suites* suites = NULL;
    WC_RNG rng;
    byte* ca = NULL;
    byte* cert = NULL;
    byte* key = NULL;
    byte* ca2 = NULL;
    byte* cert2 = NULL;
    byte* key2 = NULL;
    int caSz = 0;
    int certSz = 0;
    int keySz = 0;
    int ca2Sz = 0;
    int cert2Sz = 0;
    int key2Sz = 0;
    int count = 0;
    int type;
    word16 i;
    word16 scheme;
    word16 last = 0;
    int mldsaSeen = 0;
#ifdef OPENSSL_EXTRA
    char list[64];
    struct test_memio_ctx test_ctx;
    WOLFSSL_CTX* ctx_s = NULL;
    WOLFSSL* ssl_s = NULL;
    /* signature_algorithms_cert (50) holding one scheme */
    byte ext[8] = { 0x00, 0x32, 0x00, 0x04, 0x00, 0x02, 0x00, 0x00 };
    int found = 0;
#endif
#ifdef WOLFSSL_CERT_SETUP_CB
    int hashAlgo = 0;
    int sigAlgo = 0;
#endif

    XMEMSET(&rng, 0, sizeof(rng));
    ExpectIntNE(first, WC_COMPOSITE_NONE);
    ExpectIntEQ(wc_InitRng(&rng), 0);

    /* Composite schemes go out in code point order ahead of ML-DSA, without
     * the cert-only rows. */
    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfTLSv1_3_client_method()));
    ExpectNotNull(ssl = wolfSSL_new(ctx));
    ExpectNotNull(suites = WOLFSSL_SUITES(ssl));
    for (i = 0; EXPECT_SUCCESS() && (i + 1 < suites->hashSigAlgoSz); i += 2) {
        scheme = (word16)((suites->hashSigAlgo[i] << 8) |
            suites->hashSigAlgo[i + 1]);
        type = wc_CompositeTypeFromTlsScheme(scheme);
        if (type != WC_COMPOSITE_NONE) {
            ExpectIntEQ(wc_CompositeTypeGetTlsScheme(type, NULL, &certOnly),
                0);
            ExpectIntEQ(certOnly, 0);
            ExpectIntGT(scheme, last);
            ExpectIntEQ(mldsaSeen, 0);
            last = scheme;
            count++;
        }
        else if (suites->hashSigAlgo[i] == MLDSA_SA_MAJOR) {
            mldsaSeen = 1;
        }
    }
    for (type = test_comp_tls_next(WC_COMPOSITE_NONE);
            type != WC_COMPOSITE_NONE; type = test_comp_tls_next(type)) {
        count--;
    }
    ExpectIntEQ(count, 0);
    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);

    /* Each row has its own scheme, and scheme 0 is no row's. */
    ExpectIntEQ(wc_CompositeTypeFromTlsScheme(0), WC_COMPOSITE_NONE);
    for (type = wc_CompositeTypeNext(WC_COMPOSITE_NONE);
            type != WC_COMPOSITE_NONE; type = wc_CompositeTypeNext(type)) {
        ExpectIntEQ(wc_CompositeTypeGetTlsScheme(type, &scheme, NULL), 0);
        ExpectIntEQ(wc_CompositeTypeFromTlsScheme(scheme), type);
    #ifdef WOLFSSL_CERT_SETUP_CB
        ExpectIntEQ(wolfSSL_get_sigalg_info((byte)(scheme >> 8),
            (byte)scheme, &hashAlgo, &sigAlgo), 0);
        ExpectIntEQ(sigAlgo, (int)wc_CompositeTypeToOid(type));
        /* A legacy hash/signature pair cannot name a composite row. */
        ExpectIntNE(wolfSSL_get_sigalg_info(sha512_mac,
            COMPOSITE_SA_ALGO(type), &hashAlgo, &sigAlgo), 0);
    #endif
    }

    ExpectIntEQ(test_comp_cred_alloc(first, &rng, &ca, &caSz, &cert, &certSz,
        &key, &keySz), TEST_SUCCESS);
    XMEMSET(&t, 0, sizeof(t));
    t.cert = cert;
    t.certSz = certSz;
    t.key = key;
    t.keySz = keySz;
    t.ca = ca;
    t.caSz = caSz;
    t.clientMethod = wolfSSLv23_client_method;

#ifndef WOLFSSL_NO_TLS12
    /* No composite scheme exists below TLS 1.3. */
    t.clientMethod = wolfTLSv1_2_client_method;
    ExpectIntEQ(test_comp_tls_handshake(&t), TEST_SUCCESS);
    ExpectIntEQ(t.hsRet, -1);
    t.clientMethod = wolfSSLv23_client_method;
#endif
#ifdef TEST_COMP_TLS12_CLIENT
    ExpectIntEQ(test_comp_tls12_client(cert, certSz, key, keySz, ca, caSz),
        TEST_SUCCESS);
#endif
#ifdef TEST_COMP_TLS_MLDSA
#if !defined(WOLFSSL_NO_ML_DSA_44) && !defined(WOLFSSL_NO_ML_DSA_65)
    ExpectIntEQ(test_comp_tls_mldsa("./certs/mldsa/mldsa44-cert.der",
        "./certs/mldsa/mldsa44-key.der", "MLDSA65:MLDSA44"), TEST_SUCCESS);
    ExpectIntEQ(test_comp_tls_mldsa("./certs/mldsa/mldsa65-cert.der",
        "./certs/mldsa/mldsa65-key.der", "MLDSA44:MLDSA65"), TEST_SUCCESS);
#endif
#if !defined(WOLFSSL_NO_ML_DSA_44) && !defined(WOLFSSL_NO_ML_DSA_87)
    ExpectIntEQ(test_comp_tls_mldsa("./certs/mldsa/mldsa87-cert.der",
        "./certs/mldsa/mldsa87-key.der", "MLDSA44:MLDSA87"), TEST_SUCCESS);
#endif
#endif

    if (second != WC_COMPOSITE_NONE) {
        ExpectIntEQ(test_comp_cred_alloc(second, &rng, &ca2, &ca2Sz, &cert2,
            &cert2Sz, &key2, &key2Sz), TEST_SUCCESS);

        /* Mutual auth with another row on the client side. */
        t.mutual = 1;
        t.cliCert = cert2;
        t.cliCertSz = cert2Sz;
        t.cliKey = key2;
        t.cliKeySz = key2Sz;
        t.cliCa = ca2;
        t.cliCaSz = ca2Sz;
        ExpectIntEQ(test_comp_tls_handshake(&t), TEST_SUCCESS);
        ExpectIntEQ(t.hsRet, 0);
        ExpectIntEQ(t.clientPeerSigAlgo, COMPOSITE_SA_ALGO(first));
        ExpectIntEQ(t.serverPeerSigAlgo, COMPOSITE_SA_ALGO(second));
        t.mutual = 0;
        t.cliCert = NULL;
    }

#ifdef OPENSSL_EXTRA
    /* The client offers only the server's scheme, then only another one. */
    t.sigalgs = wc_CompositeTypeToName(first);
    ExpectIntEQ(test_comp_tls_handshake(&t), TEST_SUCCESS);
    ExpectIntEQ(t.hsRet, 0);
    ExpectIntEQ(t.nidRet, WOLFSSL_SUCCESS);
    ExpectIntEQ(t.nid, WC_NID_composite_base + first);
    if (second != WC_COMPOSITE_NONE) {
        t.sigalgs = wc_CompositeTypeToName(second);
        ExpectIntEQ(test_comp_tls_handshake(&t), TEST_SUCCESS);
        ExpectIntEQ(t.hsRet, -1);
        ExpectIntEQ(t.clientAlert, handshake_failure);
    }

    /* A composite name takes no digest, and cert-only rows are refused in
     * signature_algorithms but taken in signature_algorithms_cert. */
    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfTLSv1_3_client_method()));
    (void)XSNPRINTF(list, sizeof(list), "%s+SHA256",
        wc_CompositeTypeToName(first));
    ExpectIntEQ(wolfSSL_CTX_set1_sigalgs_list(ctx, list), WOLFSSL_FAILURE);
    ExpectIntEQ(wolfSSL_CTX_set1_sigalgs_cert_list(ctx, list),
        WOLFSSL_FAILURE);
    for (type = wc_CompositeTypeNext(WC_COMPOSITE_NONE);
            type != WC_COMPOSITE_NONE; type = wc_CompositeTypeNext(type)) {
        ExpectIntEQ(wc_CompositeTypeGetTlsScheme(type, &scheme, &certOnly), 0);
        ExpectIntEQ(wolfSSL_CTX_set1_sigalgs_list(ctx,
            wc_CompositeTypeToName(type)),
            certOnly ? WOLFSSL_FAILURE : WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_CTX_set1_sigalgs_cert_list(ctx,
            wc_CompositeTypeToName(type)), WOLFSSL_SUCCESS);
        if ((ctx != NULL) && (ctx->ourCertSigAlgo != NULL)) {
            ExpectIntEQ(ctx->ourCertSigAlgoSz, 2);
            ExpectIntEQ(ctx->ourCertSigAlgo[0], (byte)(scheme >> 8));
            ExpectIntEQ(ctx->ourCertSigAlgo[1], (byte)scheme);
        }
    }
    wolfSSL_CTX_free(ctx);
    ctx = NULL;

    /* A cert-only row goes out in signature_algorithms_cert, and a client
     * that offers it there still completes a handshake. */
    type = WC_COMPOSITE_NONE;
    #ifdef WC_COMPOSITE_HAVE_MLDSA44_RSA2048_PKCS15_SHA256
    type = WC_COMPOSITE_MLDSA44_RSA2048_PKCS15_SHA256;
    #endif
    if (type != WC_COMPOSITE_NONE) {
        ExpectIntEQ(wc_CompositeTypeGetTlsScheme(type, &scheme, NULL), 0);
        ext[6] = (byte)(scheme >> 8);
        ext[7] = (byte)scheme;
        XMEMSET(&test_ctx, 0, sizeof(test_ctx));
        ExpectIntEQ(test_memio_setup(&test_ctx, &ctx, &ctx_s, &ssl, &ssl_s,
            wolfTLSv1_3_client_method, wolfTLSv1_3_server_method), 0);
        ExpectIntEQ(wolfSSL_set1_sigalgs_cert_list(ssl,
            wc_CompositeTypeToName(type)), WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_connect(ssl), WOLFSSL_FATAL_ERROR);
        for (found = 0, i = 0; (int)i + (int)sizeof(ext) <= test_ctx.s_len;
                i++) {
            found |= (XMEMCMP(test_ctx.s_buff + i, ext, sizeof(ext)) == 0);
        }
        ExpectIntEQ(found, 1);
        wolfSSL_free(ssl_s);
        wolfSSL_free(ssl);
        ssl = NULL;
        wolfSSL_CTX_free(ctx_s);
        wolfSSL_CTX_free(ctx);
        ctx = NULL;

        t.sigalgs = NULL;
        t.certSigalgs = wc_CompositeTypeToName(type);
        ExpectIntEQ(test_comp_tls_handshake(&t), TEST_SUCCESS);
        ExpectIntEQ(t.hsRet, 0);
        t.certSigalgs = NULL;
    }
#endif

    XFREE(key2, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(cert2, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(ca2, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(key, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(cert, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(ca, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    wc_FreeRng(&rng);
#endif
    return EXPECT_RESULT();
}

/* Mutual handshakes in which each side's traditional component pends. */
int test_wc_composite_tls13_async(void)
{
    EXPECT_DECLS;
#if defined(TEST_COMP_TLS13) && defined(TEST_COMP_ASYNC)
    static const int types[] = {
        WC_COMPOSITE_MLDSA65_ECDSA_P256_SHA512,
    #ifdef WC_COMPOSITE_HAVE_MLDSA44_RSA2048_PSS_SHA256
        WC_COMPOSITE_MLDSA44_RSA2048_PSS_SHA256,
    #endif
    };
    test_comp_tls t;
    test_comp_pend pend[2];
    int devId[2] = { INVALID_DEVID, INVALID_DEVID };
    WC_RNG rng;
    byte* ca = NULL;
    byte* cert = NULL;
    byte* key = NULL;
    int caSz = 0;
    int certSz = 0;
    int keySz = 0;
    size_t i;

    XMEMSET(&rng, 0, sizeof(rng));
    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectIntEQ(test_comp_async_open(&devId[0], 0, &pend[0]), 0);
    ExpectIntEQ(test_comp_async_open(&devId[1], 1, &pend[1]), 0);
    for (i = 0; i < sizeof(types) / sizeof(types[0]); i++) {
        ExpectIntEQ(test_comp_cred_alloc(types[i], &rng, &ca, &caSz, &cert,
            &certSz, &key, &keySz), TEST_SUCCESS);
        XMEMSET(&t, 0, sizeof(t));
        t.cert = cert;
        t.certSz = certSz;
        t.key = key;
        t.keySz = keySz;
        t.ca = ca;
        t.caSz = caSz;
        t.clientMethod = wolfTLSv1_3_client_method;
        t.mutual = 1;
        t.setDevId = 1;
        t.devId[0] = devId[0];
        t.devId[1] = devId[1];
        ExpectIntEQ(test_comp_tls_handshake(&t), TEST_SUCCESS);
        ExpectIntEQ(t.hsRet, 0);
        ExpectIntEQ(t.clientPeerSigAlgo, COMPOSITE_SA_ALGO(types[i]));
        ExpectIntEQ(t.serverPeerSigAlgo, COMPOSITE_SA_ALGO(types[i]));
        XFREE(key, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        XFREE(cert, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        XFREE(ca, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        key = NULL;
        cert = NULL;
        ca = NULL;
    }
#ifdef TEST_COMP_ASYNC_CB
    ExpectIntGT(pend[0].pended, 0);
    ExpectIntGT(pend[1].pended, 0);
    ExpectIntEQ(pend[0].changed + pend[1].changed, 0);
#endif

    test_comp_async_close(&devId[1]);
    test_comp_async_close(&devId[0]);
    wc_FreeRng(&rng);
#endif
    return EXPECT_RESULT();
}

#if defined(WOLF_CRYPTO_CB) && defined(WOLF_PRIVATE_KEY_ID) && \
    defined(WC_COMPOSITE_SIGN) && defined(WC_COMPOSITE_VERIFY) && \
    defined(WC_COMPOSITE_HAVE_MLDSA65_ECDSA_P256_SHA512) && \
    !defined(WOLF_CRYPTO_CB_ONLY_ECC) && !defined(WOLF_CRYPTO_CB_ONLY_RSA) && \
    !defined(WOLF_CRYPTO_CB_ONLY_ED25519) && \
    !defined(WOLF_CRYPTO_CB_ONLY_MLDSA) && \
    !defined(WOLF_CRYPTO_CB_ONLY_COMPOSITE)
    #define TEST_COMP_DEV
    #define TEST_COMP_DEV_DEVID 0x434F4D44

typedef struct test_comp_dev {
    int calls[4];   /* composite keygen, sign, verify and check requests */
    int preHash;    /* sign and verify requests carrying PH(M) */
    int eccSign;    /* ECDSA sign requests served with eccOnly */
    int eccOnly;    /* refuse composite requests, serve ECDSA sign */
    int breakFirst; /* flip a bit of each signature's ML-DSA half */
    int pend;       /* answer composite requests with WC_PENDING_E */
    wc_CompositeKey* held; /* signs and checks in place of the request key, and
                            * keygen leaves the request key untouched */
} test_comp_dev;

/* Serves composite requests in software on the request key or held. */
static int test_comp_dev_cb(int devId, wc_CryptoInfo* info, void* ctx)
{
    test_comp_dev* d = (test_comp_dev*)ctx;
    wc_CompositeKey* key = NULL;
    wc_CompositeKey* use;
    byte* pub = NULL;
    word32 pubSz = WC_COMPOSITE_MAX_PUB_SZ;
    int ret = WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
    int op;

    if (info->algo_type != WC_ALGO_TYPE_PK) {
        return ret;
    }
    if ((info->pk.type == WC_PK_TYPE_ECDSA_SIGN) && d->eccOnly) {
        info->pk.eccsign.key->devId = INVALID_DEVID;
        ret = wc_ecc_sign_hash(info->pk.eccsign.in, info->pk.eccsign.inlen,
            info->pk.eccsign.out, info->pk.eccsign.outlen,
            info->pk.eccsign.rng, info->pk.eccsign.key);
        info->pk.eccsign.key->devId = devId;
        d->eccSign++;
        return ret;
    }
    op = info->pk.type - WC_PK_TYPE_COMPOSITE_SIG_KEYGEN;
    if ((op < 0) || (op > 3)) {
        return ret;
    }
    d->calls[op]++;
    if (d->eccOnly) {
        return ret;
    }
    if (d->pend) {
        return WC_PENDING_E;
    }
    if ((info->pk.type == WC_PK_TYPE_COMPOSITE_SIG_KEYGEN) &&
            (d->held != NULL)) {
        return 0;
    }
    if (info->pk.type == WC_PK_TYPE_COMPOSITE_SIG_KEYGEN) {
        key = (wc_CompositeKey*)info->pk.composite_kg.key;
    }
    else if (info->pk.type == WC_PK_TYPE_COMPOSITE_SIG_SIGN) {
        key = (wc_CompositeKey*)info->pk.composite_sign.key;
        d->preHash += info->pk.composite_sign.preHash;
    }
    else if (info->pk.type == WC_PK_TYPE_COMPOSITE_SIG_VERIFY) {
        key = (wc_CompositeKey*)info->pk.composite_verify.key;
        d->preHash += info->pk.composite_verify.preHash;
    }
    else {
        key = (wc_CompositeKey*)info->pk.composite_check.key;
    }
    use = ((d->held != NULL) &&
        ((info->pk.type == WC_PK_TYPE_COMPOSITE_SIG_SIGN) ||
         (info->pk.type == WC_PK_TYPE_COMPOSITE_SIG_CHECK_PRIV_KEY))) ?
        d->held : key;
    key->devId = INVALID_DEVID;
    if (info->pk.type == WC_PK_TYPE_COMPOSITE_SIG_KEYGEN) {
        ret = wc_CompositeKey_MakeKey(use, info->pk.composite_kg.rng);
    }
    else if (info->pk.type == WC_PK_TYPE_COMPOSITE_SIG_SIGN) {
        ret = (info->pk.composite_sign.preHash ? wc_CompositeKey_SignPreHash :
            wc_CompositeKey_Sign)(use, info->pk.composite_sign.context,
            info->pk.composite_sign.contextLen, info->pk.composite_sign.out,
            info->pk.composite_sign.outlen, info->pk.composite_sign.in,
            info->pk.composite_sign.inlen, info->pk.composite_sign.rng);
        if ((ret == 0) && d->breakFirst) {
            info->pk.composite_sign.out[0] ^= 0x01;
        }
    }
    else if (info->pk.type == WC_PK_TYPE_COMPOSITE_SIG_VERIFY) {
        ret = (info->pk.composite_verify.preHash ?
            wc_CompositeKey_VerifyPreHash : wc_CompositeKey_Verify)(use,
            info->pk.composite_verify.sig, info->pk.composite_verify.siglen,
            info->pk.composite_verify.context,
            info->pk.composite_verify.contextLen, info->pk.composite_verify.in,
            info->pk.composite_verify.inlen, info->pk.composite_verify.res);
    }
    else {
        ret = wc_CompositeKey_CheckKey(use);
        /* The request key carries the public key to check against. */
        if ((ret == 0) && (use != key)) {
            pub = (byte*)XMALLOC(pubSz, NULL, DYNAMIC_TYPE_TMP_BUFFER);
            ret = (pub == NULL) ? MEMORY_E :
                wc_CompositeKey_ExportPublic(key, pub, &pubSz);
        }
        if ((ret == 0) && (use != key)) {
            ret = wc_CompositeKey_CheckPubKey(use, pub, pubSz);
        }
        XFREE(pub, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    }
    key->devId = devId;
    return ret;
}

/* A key on the test device, or NULL. */
static wc_CompositeKey* test_comp_dev_new(int type)
{
    wc_CompositeKey* key = (wc_CompositeKey*)XMALLOC(sizeof(*key), NULL,
        DYNAMIC_TYPE_TMP_BUFFER);

    if ((key != NULL) && ((wc_CompositeKey_Init(key, NULL,
            TEST_COMP_DEV_DEVID) != 0) ||
            (wc_CompositeKey_SetType(key, type) != 0))) {
        test_comp_delete(key);
        key = NULL;
    }
    return key;
}
#endif

/* A device serving whole requests, one serving only ECDSA, one that pends,
 * and keys named on a device. */
int test_wc_composite_cryptocb(void)
{
    EXPECT_DECLS;
#ifdef TEST_COMP_DEV
    static const byte msg[] = "device";
    static const byte ctx[] = "ctx";
    const int type = WC_COMPOSITE_MLDSA65_ECDSA_P256_SHA512;
    test_comp_dev d;
    WC_RNG rng;
    wc_CompositeKey* key = NULL;
    wc_CompositeKey* vfy = NULL;
    wc_CompositeKey* held = NULL;
    wc_CompositeKey* idKey = NULL;
    byte* sig = NULL;
    byte* pub = NULL;
    byte* pub2 = NULL;
    byte ph[WC_SHA512_DIGEST_SIZE];
    byte id[WC_COMPOSITE_MAX_ID_LEN + 1];
    word32 sigSz = TEST_COMP_BUF_SZ;
    word32 pubSz = WC_COMPOSITE_MAX_PUB_SZ;
    word32 pub2Sz = WC_COMPOSITE_MAX_PUB_SZ;
    word32 phSz = sizeof(ph);
    int res = 0;

    XMEMSET(&d, 0, sizeof(d));
    XMEMSET(&rng, 0, sizeof(rng));
    XMEMSET(id, 0x49, sizeof(id));
    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectIntEQ(wc_CryptoCb_RegisterDevice(TEST_COMP_DEV_DEVID,
        test_comp_dev_cb, &d), 0);
    ExpectNotNull(sig = (byte*)XMALLOC(TEST_COMP_BUF_SZ, NULL,
        DYNAMIC_TYPE_TMP_BUFFER));
    ExpectNotNull(pub = (byte*)XMALLOC(pubSz, NULL, DYNAMIC_TYPE_TMP_BUFFER));
    ExpectNotNull(pub2 = (byte*)XMALLOC(pub2Sz, NULL,
        DYNAMIC_TYPE_TMP_BUFFER));
    ExpectNotNull(key = test_comp_dev_new(type));
    ExpectNotNull(vfy = test_comp_new(type));

    ExpectIntEQ(wc_CompositeKey_MakeKey(key, &rng), 0);
    ExpectIntEQ(wc_CompositeKey_ExportPublic(key, pub, &pubSz), 0);
    ExpectIntEQ(wc_CompositeKey_ImportPublic(vfy, pub, pubSz), 0);
    ExpectIntEQ(wc_CompositeKey_Sign(key, ctx, sizeof(ctx), sig, &sigSz, msg,
        sizeof(msg), &rng), 0);
    ExpectIntEQ(wc_CompositeKey_Verify(vfy, sig, sigSz, ctx, sizeof(ctx), msg,
        sizeof(msg), &res), 0);
    ExpectIntEQ(res, 1);
    ExpectIntEQ(wc_CompositeTypePreHash(type, msg, sizeof(msg), ph, &phSz,
        NULL, INVALID_DEVID), 0);
    sigSz = TEST_COMP_BUF_SZ;
    ExpectIntEQ(wc_CompositeKey_SignPreHash(key, ctx, sizeof(ctx), sig, &sigSz,
        ph, phSz, &rng), 0);
    res = 0;
    ExpectIntEQ(wc_CompositeKey_Verify(key, sig, sigSz, ctx, sizeof(ctx), msg,
        sizeof(msg), &res), 0);
    ExpectIntEQ(res, 1);
    res = 0;
    ExpectIntEQ(wc_CompositeKey_VerifyPreHash(key, sig, sigSz, ctx,
        sizeof(ctx), ph, phSz, &res), 0);
    ExpectIntEQ(res, 1);
    ExpectIntEQ(wc_CompositeKey_CheckKey(key), 0);
    ExpectIntEQ(d.calls[0], 1);
    ExpectIntEQ(d.calls[1], 2);
    ExpectIntEQ(d.calls[2], 2);
    ExpectIntEQ(d.calls[3], 1);
    ExpectIntEQ(d.preHash, 2);
    d.pend = 1;
    sigSz = TEST_COMP_BUF_SZ;
    ExpectIntEQ(wc_CompositeKey_Sign(key, ctx, sizeof(ctx), sig, &sigSz, msg,
        sizeof(msg), &rng), WC_NO_ERR_TRACE(BAD_STATE_E));
    d.pend = 0;
    test_comp_delete(key);
    key = NULL;

    /* Keygen falls back to software, so the ECC component has the devId. */
    d.eccOnly = 1;
    ExpectNotNull(key = test_comp_dev_new(type));
    ExpectIntEQ(wc_CompositeKey_MakeKey(key, &rng), 0);
    pubSz = WC_COMPOSITE_MAX_PUB_SZ;
    ExpectIntEQ(wc_CompositeKey_ExportPublic(key, pub, &pubSz), 0);
    ExpectIntEQ(wc_CompositeKey_ImportPublic(vfy, pub, pubSz), 0);
    sigSz = TEST_COMP_BUF_SZ;
    ExpectIntEQ(wc_CompositeKey_Sign(key, ctx, sizeof(ctx), sig, &sigSz, msg,
        sizeof(msg), &rng), 0);
    ExpectIntEQ(d.calls[1], 4);
    ExpectIntEQ(d.eccSign, 1);
    res = 0;
    ExpectIntEQ(wc_CompositeKey_Verify(vfy, sig, sigSz, ctx, sizeof(ctx), msg,
        sizeof(msg), &res), 0);
    ExpectIntEQ(res, 1);
    d.eccOnly = 0;

    ExpectNotNull(idKey = (wc_CompositeKey*)XMALLOC(sizeof(*idKey), NULL,
        DYNAMIC_TYPE_TMP_BUFFER));
    if (idKey != NULL) {
        XMEMSET(idKey, 0, sizeof(*idKey));
    }
    ExpectIntEQ(wc_CompositeKey_InitId(idKey, type, id, sizeof(id), NULL,
        TEST_COMP_DEV_DEVID), WC_NO_ERR_TRACE(BUFFER_E));
    ExpectIntEQ(wc_CompositeKey_InitId(idKey, WC_COMPOSITE_NONE, id, 1, NULL,
        TEST_COMP_DEV_DEVID), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_CompositeKey_InitLabel(idKey, type, "", NULL,
        TEST_COMP_DEV_DEVID), WC_NO_ERR_TRACE(BUFFER_E));

    ExpectNotNull(held = test_comp_new(type));
    ExpectIntEQ(wc_CompositeKey_MakeKey(held, &rng), 0);
    ExpectIntEQ(wc_CompositeKey_ExportPublic(held, pub2, &pub2Sz), 0);
    ExpectIntEQ(wc_CompositeKey_ImportPublic(vfy, pub2, pub2Sz), 0);
    d.held = held;
    /* A key the device generates leaves no software key behind. */
    ExpectIntEQ(wc_CompositeKey_MakeKey(key, &rng), 0);
    ExpectIntEQ(wc_CompositeKey_ExportPublic(key, pub, &pubSz),
        WC_NO_ERR_TRACE(MISSING_KEY));
    ExpectIntEQ(wc_CompositeKey_InitLabel(idKey, type, "held", NULL,
        TEST_COMP_DEV_DEVID), 0);
    sigSz = TEST_COMP_BUF_SZ;
    ExpectIntEQ(wc_CompositeKey_Sign(idKey, ctx, sizeof(ctx), sig, &sigSz, msg,
        sizeof(msg), &rng), 0);
    res = 0;
    ExpectIntEQ(wc_CompositeKey_Verify(vfy, sig, sigSz, ctx, sizeof(ctx), msg,
        sizeof(msg), &res), 0);
    ExpectIntEQ(res, 1);
    ExpectIntEQ(wc_CompositeKey_ImportPublic(idKey, pub2, pub2Sz), 0);
    ExpectIntEQ(wc_CompositeKey_CheckKey(idKey), 0);
    ExpectIntEQ(wc_CompositeKey_ImportPublic(idKey, pub, pubSz), 0);
    ExpectIntEQ(wc_CompositeKey_CheckKey(idKey),
        WC_NO_ERR_TRACE(PUBLIC_KEY_E));
    wc_CompositeKey_Free(idKey);

    /* With the device refusing, a named key neither signs nor is made in
     * software. */
    d.eccOnly = 1;
    ExpectIntEQ(wc_CompositeKey_InitId(idKey, type, id, 4, NULL,
        TEST_COMP_DEV_DEVID), 0);
    sigSz = TEST_COMP_BUF_SZ;
    ExpectIntEQ(wc_CompositeKey_Sign(idKey, ctx, sizeof(ctx), sig, &sigSz, msg,
        sizeof(msg), &rng), WC_NO_ERR_TRACE(MISSING_KEY));
#ifdef WC_CRYPTOCB_KEYGEN_ID_CHECK
    ExpectIntEQ(wc_CompositeKey_MakeKey(idKey, &rng),
        WC_NO_ERR_TRACE(NO_VALID_DEVID));
#endif

    wc_CompositeKey_Free(idKey);
    XFREE(idKey, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    test_comp_delete(held);
    test_comp_delete(vfy);
    test_comp_delete(key);
    XFREE(pub2, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(pub, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(sig, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    wc_CryptoCb_UnRegisterDevice(TEST_COMP_DEV_DEVID);
    wc_FreeRng(&rng);
#endif
    return EXPECT_RESULT();
}

#if defined(TEST_COMP_TLS13) && defined(TEST_COMP_DEV)
/* Decode a PKCS #8 composite key of type into a new software key. */
static wc_CompositeKey* test_comp_decode(int type, const byte* der, int derSz)
{
    wc_CompositeKey* key = test_comp_new(type);
    word32 idx = 0;

    if ((key != NULL) && (wc_CompositeKey_PrivateKeyDecode(key, der,
            (word32)derSz, &idx) != 0)) {
        test_comp_delete(key);
        key = NULL;
    }
    return key;
}

/* Server-only TLS 1.3 with the device test_comp_dev and held. */
static void test_comp_dev_tls(test_comp_tls* t, const byte* ca, int caSz,
    const byte* cert, int certSz)
{
    XMEMSET(t, 0, sizeof(*t));
    t->cert = cert;
    t->certSz = certSz;
    t->ca = ca;
    t->caSz = caSz;
    t->clientMethod = wolfTLSv1_3_client_method;
    t->setDevId = 1;
    t->devId[0] = INVALID_DEVID;
    t->devId[1] = TEST_COMP_DEV_DEVID;
}
#endif

/* A server key held only by a device: it signs and checks against the cert,
 * and a broken ML-DSA half or another held key fails. */
int test_wc_composite_tls13_devkey(void)
{
    EXPECT_DECLS;
#if defined(TEST_COMP_TLS13) && defined(TEST_COMP_DEV) && \
    defined(WOLF_PRIVATE_KEY_ID) && !defined(NO_CHECK_PRIVATE_KEY)
    static const byte id[] = { 0x01, 0x02, 0x03, 0x04 };
    const int type = WC_COMPOSITE_MLDSA65_ECDSA_P256_SHA512;
    test_comp_tls t;
    test_comp_dev d;
    WC_RNG rng;
    wc_CompositeKey* own = NULL;
    wc_CompositeKey* other = NULL;
    byte* ca = NULL;
    byte* cert = NULL;
    byte* key = NULL;
    int caSz = 0;
    int certSz = 0;
    int keySz = 0;

    XMEMSET(&d, 0, sizeof(d));
    XMEMSET(&rng, 0, sizeof(rng));
    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectIntEQ(test_comp_cred_alloc(type, &rng, &ca, &caSz, &cert, &certSz,
        &key, &keySz), TEST_SUCCESS);
    ExpectNotNull(own = test_comp_decode(type, key, keySz));
    d.held = own;
    ExpectIntEQ(wc_CryptoCb_RegisterDevice(TEST_COMP_DEV_DEVID,
        test_comp_dev_cb, &d), 0);

    test_comp_dev_tls(&t, ca, caSz, cert, certSz);
    t.keyId = id;
    t.keyIdSz = (int)sizeof(id);
    ExpectIntEQ(test_comp_tls_handshake(&t), TEST_SUCCESS);
    ExpectIntEQ(t.hsRet, 0);
    ExpectIntEQ(t.checkRet, WOLFSSL_SUCCESS);
    ExpectIntEQ(t.clientPeerSigAlgo, COMPOSITE_SA_ALGO(type));
    ExpectIntEQ(d.calls[1], 1);
    ExpectIntEQ(d.calls[3], 1);

    d.breakFirst = 1;
    test_comp_dev_tls(&t, ca, caSz, cert, certSz);
    t.keyId = id;
    t.keyIdSz = (int)sizeof(id);
    ExpectIntEQ(test_comp_tls_handshake(&t), TEST_SUCCESS);
    ExpectIntNE(t.hsRet, 0);
    ExpectIntEQ(t.clientErr, WC_NO_ERR_TRACE(SIG_VERIFY_E));
    ExpectIntEQ(d.calls[1], 2);

    d.breakFirst = 0;
    ExpectNotNull(other = test_comp_new(type));
    ExpectIntEQ(wc_CompositeKey_MakeKey(other, &rng), 0);
    d.held = other;
    test_comp_dev_tls(&t, ca, caSz, cert, certSz);
    t.keyId = id;
    t.keyIdSz = (int)sizeof(id);
    ExpectIntEQ(test_comp_tls_handshake(&t), TEST_SUCCESS);
    ExpectIntEQ(t.checkRet, WOLFSSL_FAILURE);

    wc_CryptoCb_UnRegisterDevice(TEST_COMP_DEV_DEVID);
    test_comp_delete(other);
    test_comp_delete(own);
    XFREE(key, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(cert, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(ca, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    wc_FreeRng(&rng);
#endif
    return EXPECT_RESULT();
}

/* A composite scheme names its row: the server announces the P-384 row's
 * scheme for a P-256 row certificate and signs validly with the P-256 key. */
int test_wc_composite_tls13_binding(void)
{
    EXPECT_DECLS;
#if defined(TEST_COMP_TLS13) && defined(TEST_COMP_DEV) && \
    defined(WC_COMPOSITE_HAVE_MLDSA65_ECDSA_P384_SHA512)
    const int certType = WC_COMPOSITE_MLDSA65_ECDSA_P256_SHA512;
    const int keyType = WC_COMPOSITE_MLDSA65_ECDSA_P384_SHA512;
    test_comp_tls t;
    test_comp_dev d;
    WC_RNG rng;
    byte* ca = NULL;
    byte* cert = NULL;
    byte* key = NULL;
    byte* ca2 = NULL;
    byte* cert2 = NULL;
    byte* key2 = NULL;
    int caSz = 0;
    int certSz = 0;
    int keySz = 0;
    int ca2Sz = 0;
    int cert2Sz = 0;
    int key2Sz = 0;

    XMEMSET(&d, 0, sizeof(d));
    XMEMSET(&rng, 0, sizeof(rng));
    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectIntEQ(test_comp_cred_alloc(certType, &rng, &ca, &caSz, &cert,
        &certSz, &key, &keySz), TEST_SUCCESS);
    ExpectIntEQ(test_comp_cred_alloc(keyType, &rng, &ca2, &ca2Sz, &cert2,
        &cert2Sz, &key2, &key2Sz), TEST_SUCCESS);
    ExpectNotNull(d.held = test_comp_decode(certType, key, keySz));
    ExpectIntEQ(wc_CryptoCb_RegisterDevice(TEST_COMP_DEV_DEVID,
        test_comp_dev_cb, &d), 0);

    test_comp_dev_tls(&t, ca, caSz, cert, certSz);
    t.key = key;
    t.keySz = keySz;
    ExpectIntEQ(test_comp_tls_handshake(&t), TEST_SUCCESS);
    ExpectIntEQ(t.hsRet, 0);

    test_comp_dev_tls(&t, ca, caSz, cert, certSz);
    t.key = key2;
    t.keySz = key2Sz;
    ExpectIntEQ(test_comp_tls_handshake(&t), TEST_SUCCESS);
    ExpectIntNE(t.hsRet, 0);
    ExpectIntEQ(t.clientErr, WC_NO_ERR_TRACE(SIG_VERIFY_E));
    ExpectIntEQ(t.clientPeerSigAlgo, COMPOSITE_SA_ALGO(keyType));
    ExpectIntEQ(d.calls[1], 2);

    wc_CryptoCb_UnRegisterDevice(TEST_COMP_DEV_DEVID);
    test_comp_delete(d.held);
    XFREE(key2, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(cert2, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(ca2, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(key, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(cert, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(ca, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    wc_FreeRng(&rng);
#endif
    return EXPECT_RESULT();
}

/* DTLS 1.3 mutual auth with the largest row, whose Certificate and
 * CertificateVerify each span several datagrams. */
int test_wc_composite_dtls13(void)
{
    EXPECT_DECLS;
#if defined(TEST_COMP_TLS13) && defined(WOLFSSL_DTLS13)
    test_comp_tls t;
    WC_RNG rng;
    byte* ca = NULL;
    byte* cert = NULL;
    byte* key = NULL;
    int caSz = 0;
    int certSz = 0;
    int keySz = 0;
    int type = test_comp_tls_largest();

    XMEMSET(&rng, 0, sizeof(rng));
    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectIntEQ(test_comp_cred_alloc(type, &rng, &ca, &caSz, &cert, &certSz,
        &key, &keySz), TEST_SUCCESS);
    XMEMSET(&t, 0, sizeof(t));
    t.cert = cert;
    t.certSz = certSz;
    t.key = key;
    t.keySz = keySz;
    t.ca = ca;
    t.caSz = caSz;
    t.clientMethod = wolfDTLSv1_3_client_method;
    t.serverMethod = wolfDTLSv1_3_server_method;
    t.mutual = 1;
    ExpectIntEQ(test_comp_tls_handshake(&t), TEST_SUCCESS);
    ExpectIntEQ(t.hsRet, 0);
    ExpectIntEQ(t.clientPeerSigAlgo, COMPOSITE_SA_ALGO(type));
    ExpectIntEQ(t.serverPeerSigAlgo, COMPOSITE_SA_ALGO(type));

    XFREE(key, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(cert, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(ca, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    wc_FreeRng(&rng);
#endif
    return EXPECT_RESULT();
}

/* Post-handshake auth with another row on the client side, over TLS and
 * DTLS 1.3, then with a CertificateRequest listing none of its schemes. */
int test_wc_composite_tls13_pha(void)
{
    EXPECT_DECLS;
#if defined(TEST_COMP_TLS13) && defined(WOLFSSL_POST_HANDSHAKE_AUTH)
    test_comp_tls t;
    WC_RNG rng;
    byte* ca = NULL;
    byte* cert = NULL;
    byte* key = NULL;
    byte* ca2 = NULL;
    byte* cert2 = NULL;
    byte* key2 = NULL;
    int caSz = 0;
    int certSz = 0;
    int keySz = 0;
    int ca2Sz = 0;
    int cert2Sz = 0;
    int key2Sz = 0;
    int first = test_comp_tls_next(WC_COMPOSITE_NONE);
    int second = test_comp_tls_next(first);

    if (second == WC_COMPOSITE_NONE) {
        second = first;
    }
    XMEMSET(&rng, 0, sizeof(rng));
    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectIntEQ(test_comp_cred_alloc(first, &rng, &ca, &caSz, &cert, &certSz,
        &key, &keySz), TEST_SUCCESS);
    ExpectIntEQ(test_comp_cred_alloc(second, &rng, &ca2, &ca2Sz, &cert2,
        &cert2Sz, &key2, &key2Sz), TEST_SUCCESS);

    XMEMSET(&t, 0, sizeof(t));
    t.cert = cert;
    t.certSz = certSz;
    t.key = key;
    t.keySz = keySz;
    t.ca = ca;
    t.caSz = caSz;
    t.cliCert = cert2;
    t.cliCertSz = cert2Sz;
    t.cliKey = key2;
    t.cliKeySz = key2Sz;
    t.cliCa = ca2;
    t.cliCaSz = ca2Sz;
    t.clientMethod = wolfTLSv1_3_client_method;
    t.mutual = 1;
    t.pha = 1;
    ExpectIntEQ(test_comp_tls_handshake(&t), TEST_SUCCESS);
    ExpectIntEQ(t.hsRet, 0);
    ExpectIntEQ(t.phaCliRet, 1);
    ExpectIntEQ(t.phaRet, 1);
    ExpectIntEQ(t.serverPeerSigAlgo, COMPOSITE_SA_ALGO(second));

#ifdef WOLFSSL_DTLS13
    t.clientMethod = wolfDTLSv1_3_client_method;
    t.serverMethod = wolfDTLSv1_3_server_method;
    ExpectIntEQ(test_comp_tls_handshake(&t), TEST_SUCCESS);
    ExpectIntEQ(t.hsRet, 0);
    ExpectIntEQ(t.phaCliRet, 1);
    ExpectIntEQ(t.phaRet, 1);
    ExpectIntEQ(t.serverPeerSigAlgo, COMPOSITE_SA_ALGO(second));
    t.clientMethod = wolfTLSv1_3_client_method;
    t.serverMethod = NULL;
#endif

#ifdef OPENSSL_EXTRA
    /* The server fails rather than waiting for an answer. */
    if (second != first) {
        t.serverSigalgs = wc_CompositeTypeToName(first);
        ExpectIntEQ(test_comp_tls_handshake(&t), TEST_SUCCESS);
        ExpectIntEQ(t.hsRet, 0);
        ExpectIntEQ(t.phaRet, -1);
        ExpectIntNE(t.phaErr, WOLFSSL_ERROR_WANT_READ);
    }
#endif

    XFREE(key2, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(cert2, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(ca2, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(key, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(cert, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(ca, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    wc_FreeRng(&rng);
#endif
    return EXPECT_RESULT();
}

/* The default buckets are sized for ML-DSA only without SESSION_CERTS. */
#if defined(TEST_COMP_TLS13) && defined(WOLFSSL_STATIC_MEMORY) && \
    !defined(WOLFSSL_STATIC_MEMORY_LEAN) && !defined(WOLFSSL_NO_MALLOC) && \
    !defined(SESSION_CERTS) && (LARGEST_MEM_BUCKET >= 131072)
    #define TEST_COMP_STATIC_MEM
    #define TEST_COMP_STATIC_MEM_SZ (2 * 1024 * 1024)
#endif

/* A handshake with the largest row fits the default static memory buckets. */
int test_wc_composite_tls13_static_mem(void)
{
    EXPECT_DECLS;
#ifdef TEST_COMP_STATIC_MEM
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    WC_RNG rng;
    byte* memC = NULL;
    byte* memS = NULL;
    byte* ca = NULL;
    byte* cert = NULL;
    byte* key = NULL;
    int caSz = 0;
    int certSz = 0;
    int keySz = 0;
    int type = test_comp_tls_largest();

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    XMEMSET(&rng, 0, sizeof(rng));
    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectIntEQ(test_comp_cred_alloc(type, &rng, &ca, &caSz, &cert, &certSz,
        &key, &keySz), TEST_SUCCESS);
    ExpectNotNull(memC = (byte*)XMALLOC(TEST_COMP_STATIC_MEM_SZ, NULL,
        DYNAMIC_TYPE_TMP_BUFFER));
    ExpectNotNull(memS = (byte*)XMALLOC(TEST_COMP_STATIC_MEM_SZ, NULL,
        DYNAMIC_TYPE_TMP_BUFFER));
    ExpectIntEQ(wolfSSL_CTX_load_static_memory(&ctx_c,
        wolfTLSv1_3_client_method_ex, memC, TEST_COMP_STATIC_MEM_SZ,
        WOLFMEM_GENERAL, 1), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_load_static_memory(&ctx_s,
        wolfTLSv1_3_server_method_ex, memS, TEST_COMP_STATIC_MEM_SZ,
        WOLFMEM_GENERAL, 1), WOLFSSL_SUCCESS);
    if (EXPECT_SUCCESS()) {
        wolfSSL_SetIORecv(ctx_c, test_memio_read_cb);
        wolfSSL_SetIOSend(ctx_c, test_memio_write_cb);
        wolfSSL_SetIORecv(ctx_s, test_memio_read_cb);
        wolfSSL_SetIOSend(ctx_s, test_memio_write_cb);
    }
    ExpectIntEQ(wolfSSL_CTX_use_certificate_buffer(ctx_s, cert, certSz,
        WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_use_PrivateKey_buffer(ctx_s, key, keySz,
        WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_load_verify_buffer(ctx_c, ca, caSz,
        WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);
    wolfSSL_CTX_set_verify(ctx_c, WOLFSSL_VERIFY_PEER, NULL);
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        NULL, NULL), 0);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    if (EXPECT_SUCCESS()) {
        ExpectIntEQ(ssl_c->options.peerSigAlgo, COMPOSITE_SA_ALGO(type));
    }

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    XFREE(memS, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(memC, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(key, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(cert, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(ca, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    wc_FreeRng(&rng);
#endif
    return EXPECT_RESULT();
}

/* An X9.146 dual certificate cannot carry a composite key yet: a composite
 * alternative key fails to load and cannot make the alternative signature. */
int test_wc_composite_dual_alg(void)
{
    EXPECT_DECLS;
#if defined(TEST_COMP_TLS13) && defined(WOLFSSL_DUAL_ALG_CERTS)
    int type = test_comp_tls_next(WC_COMPOSITE_NONE);
    wc_CompositeKey* key = NULL;
    WOLFSSL_CTX* ctx = NULL;
    ecc_key ecc;
    Cert cert;
    WC_RNG rng;
    byte* der = NULL;
    byte* sapki = NULL;
    byte sig[64];
    int sapkiSz = 0;
    int sz = 0;

    XMEMSET(&rng, 0, sizeof(rng));
    XMEMSET(&ecc, 0, sizeof(ecc));
    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectNotNull(der = (byte*)XMALLOC(TEST_COMP_CERT_SZ, NULL,
        DYNAMIC_TYPE_TMP_BUFFER));
    ExpectNotNull(sapki = (byte*)XMALLOC(TEST_COMP_BUF_SZ, NULL,
        DYNAMIC_TYPE_TMP_BUFFER));
    ExpectNotNull(key = test_comp_new(type));
    ExpectIntEQ(test_comp_make(key, type, &rng), 0);
    ExpectIntGT(sapkiSz = wc_CompositeKey_PublicKeyToDer(key, sapki,
        TEST_COMP_BUF_SZ, 1), 0);
    ExpectIntEQ(wc_ecc_init(&ecc), 0);
    ExpectIntEQ(wc_ecc_make_key(&rng, 32, &ecc), 0);

    ExpectIntEQ(wc_InitCert(&cert), 0);
    XSTRNCPY(cert.subject.commonName, "dual composite", CTC_NAME_SIZE - 1);
    cert.sigType = CTC_SHA256wECDSA;
    ExpectIntEQ(wc_SetCustomExtension(&cert, 0, "2.5.29.72", sapki,
        (word32)sapkiSz), 0);
    ExpectIntGT(wc_MakeCert_ex(&cert, der, TEST_COMP_CERT_SZ, ECC_TYPE, &ecc,
        &rng), 0);
    ExpectIntGT(sz = wc_SignCert_ex(cert.bodySz, cert.sigType, der,
        TEST_COMP_CERT_SZ, ECC_TYPE, &ecc, &rng), 0);
    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfSSLv23_server_method()));
    ExpectIntEQ(wolfSSL_CTX_use_certificate_buffer(ctx, der, sz,
        WOLFSSL_FILETYPE_ASN1), WC_NO_ERR_TRACE(NOT_COMPILED_IN));
    ExpectIntEQ(wc_MakeSigWithBitStr(sig, (int)sizeof(sig),
        (int)wc_CompositeTypeToOid(type), der, (word32)sz, COMPOSITE_TYPE, key,
        &rng), WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    wolfSSL_CTX_free(ctx);
    wc_ecc_free(&ecc);
    test_comp_delete(key);
    XFREE(sapki, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(der, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    wc_FreeRng(&rng);
#endif
    return EXPECT_RESULT();
}

/* A password-encrypted PKCS #8 composite key loads and signs, though the
 * loader keeps it without its PKCS #8 header. */
int test_wc_composite_tls13_enc_key(void)
{
    EXPECT_DECLS;
#if defined(TEST_COMP_TLS13) && defined(WOLFSSL_ENCRYPTED_KEYS) && \
    !defined(NO_PWDBASED) && defined(WOLFSSL_AES_256) && \
    !defined(NO_AES_CBC) && defined(HAVE_PBKDF2) && !defined(NO_ASN_CRYPT)
    int type = test_comp_tls_next(WC_COMPOSITE_NONE);
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    WC_RNG rng;
    byte* ca = NULL;
    byte* cert = NULL;
    byte* key = NULL;
    byte* enc = NULL;
    wc_CompositeKey* k = NULL;
    word32 idx = 0;
    int checkRet = -1;
    int caSz = 0;
    int certSz = 0;
    int keySz = 0;
    int ret = 0;
    word32 encSz = TEST_COMP_BUF_SZ + 256;

    XMEMSET(&rng, 0, sizeof(rng));
    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectNotNull(ca = (byte*)XMALLOC(TEST_COMP_CERT_SZ, NULL,
        DYNAMIC_TYPE_TMP_BUFFER));
    ExpectNotNull(cert = (byte*)XMALLOC(TEST_COMP_CERT_SZ, NULL,
        DYNAMIC_TYPE_TMP_BUFFER));
    ExpectNotNull(key = (byte*)XMALLOC(TEST_COMP_BUF_SZ, NULL,
        DYNAMIC_TYPE_TMP_BUFFER));
    ExpectNotNull(enc = (byte*)XMALLOC(encSz, NULL, DYNAMIC_TYPE_TMP_BUFFER));
    ExpectIntEQ(test_comp_cred(type, &rng, ca, &caSz, cert, &certSz, key,
        &keySz), TEST_SUCCESS);
    ExpectNotNull(k = test_comp_new(type));
    ExpectIntEQ(wc_CompositeKey_PrivateKeyDecode(k, key, (word32)keySz,
        &idx), 0);
    if (EXPECT_SUCCESS()) {
        checkRet = wc_CompositeKey_CheckKey(k);
    }
    test_comp_delete(k);
    ExpectIntGT(ret = wc_EncryptPKCS8Key(key, (word32)keySz, enc, &encSz,
        "yassl123", 8, PKCS5, PBES2, AES256CBCb, NULL, 0,
        WC_PKCS12_ITT_DEFAULT, &rng, NULL), 0);
    /* encSz still holds the buffer size. */
    encSz = (word32)ret;

    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, NULL, NULL,
        wolfSSLv23_client_method, wolfSSLv23_server_method), 0);
    wolfSSL_CTX_set_default_passwd_cb(ctx_s, PasswordCallBack);
    ExpectIntEQ(wolfSSL_CTX_use_certificate_buffer(ctx_s, cert, certSz,
        WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_use_PrivateKey_buffer(ctx_s, enc, (long)encSz,
        WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);
    /* The pair is only confirmed when both components can check a key. */
    ExpectIntEQ(wolfSSL_CTX_check_private_key(ctx_s), (checkRet == 0) ?
        WOLFSSL_SUCCESS : WOLFSSL_FAILURE);
    ExpectIntEQ(wolfSSL_CTX_load_verify_buffer(ctx_c, ca, caSz,
        WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfSSLv23_client_method, wolfSSLv23_server_method), 0);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    XFREE(enc, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(key, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(cert, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(ca, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    wc_FreeRng(&rng);
#endif
    return EXPECT_RESULT();
}

#if defined(WOLFSSL_HAVE_COMPOSITE_SIG) && defined(WC_COMPOSITE_SIGN) && \
    defined(WC_COMPOSITE_VERIFY)
static int test_comp_roundtrip_type(int type, WC_RNG* rng)
{
    EXPECT_DECLS;
    static const byte msg[] = "composite round trip";
    static const byte ctx[] = "ctx";
#ifdef HAVE_ECC
    wc_CompositeInfo info;
#endif
    wc_CompositeKey* key = NULL;
    wc_CompositeKey* key2 = NULL;
    byte* sig = NULL;
    byte* buf = NULL;
    byte ph[64];
    word32 phSz = 0;
    word32 maxSz = 0;
    word32 sigSz = 0;
    word32 bufSz = TEST_COMP_BUF_SZ;
    word32 len = 0;
    word32 idx = 0;
    int res = 0;
    int ret = 0;

    ExpectNotNull(key = test_comp_new(type));
    ExpectNotNull(key2 = test_comp_new(type));
    ExpectNotNull(sig = (byte*)XMALLOC(TEST_COMP_BUF_SZ, NULL,
        DYNAMIC_TYPE_TMP_BUFFER));
    ExpectNotNull(buf = (byte*)XMALLOC(TEST_COMP_BUF_SZ, NULL,
        DYNAMIC_TYPE_TMP_BUFFER));
    ExpectIntEQ(wc_CompositeKey_GetType(key), type);
    ExpectIntEQ(test_comp_make(key, type, rng), 0);
#ifdef WOLFSSL_MLDSA_CHECK_KEY
    ExpectIntEQ(wc_CompositeKey_CheckKey(key), 0);
#endif

    ExpectIntEQ(wc_CompositeKey_GetSigLen(key, &maxSz), 0);
    sigSz = maxSz;
    ExpectIntEQ(wc_CompositeKey_Sign(key, ctx, sizeof(ctx), sig, &sigSz, msg,
        sizeof(msg), rng), 0);
    ExpectIntLE(sigSz, maxSz);
    ExpectIntEQ(wc_CompositeKey_Verify(key, sig, sigSz, ctx, sizeof(ctx), msg,
        sizeof(msg), &res), 0);
    ExpectIntEQ(res, 1);

    /* Wrong context, a flipped first and last byte, and a trailing byte. */
    ExpectIntEQ(wc_CompositeKey_Verify(key, sig, sigSz, NULL, 0, msg,
        sizeof(msg), &res), 0);
    ExpectIntEQ(res, 0);
    if (sig != NULL) {
        sig[0] ^= 0x01;
        res = 1;
        ExpectTrue(test_comp_rejected(wc_CompositeKey_Verify(key, sig, sigSz,
            ctx, sizeof(ctx), msg, sizeof(msg), &res), res));
        sig[0] ^= 0x01;
        sig[sigSz - 1] ^= 0x01;
        res = 1;
        ExpectTrue(test_comp_rejected(wc_CompositeKey_Verify(key, sig, sigSz,
            ctx, sizeof(ctx), msg, sizeof(msg), &res), res));
        sig[sigSz - 1] ^= 0x01;
        sig[sigSz] = 0x00;
        res = 1;
        ExpectTrue(test_comp_rejected(wc_CompositeKey_Verify(key, sig,
            sigSz + 1, ctx, sizeof(ctx), msg, sizeof(msg), &res), res));
    }

    /* The prehash API agrees with the message API. */
    phSz = sizeof(ph);
    ExpectIntEQ(wc_CompositeTypePreHash(type, msg, sizeof(msg), ph, &phSz,
        NULL, INVALID_DEVID), 0);
    ExpectIntEQ(wc_CompositeKey_VerifyPreHash(key, sig, sigSz, ctx,
        sizeof(ctx), ph, phSz, &res), 0);
    ExpectIntEQ(res, 1);
    sigSz = maxSz;
    ExpectIntEQ(wc_CompositeKey_SignPreHash(key, NULL, 0, sig, &sigSz, ph, phSz,
        rng), 0);
    ExpectIntEQ(wc_CompositeKey_Verify(key, sig, sigSz, NULL, 0, msg,
        sizeof(msg), &res), 0);
    ExpectIntEQ(res, 1);

    /* The exported public key verifies in a second key. */
    ExpectIntEQ(wc_CompositeKey_ExportPublic(key, buf, &bufSz), 0);
    ExpectIntEQ(wc_CompositeKey_GetPubLen(key, &len), 0);
    ExpectIntEQ(len, bufSz);
    ExpectIntLE(len, WC_COMPOSITE_MAX_PUB_SZ);
    ExpectIntEQ(wc_CompositeKey_ImportPublic(key2, buf, bufSz), 0);
    res = 0;
    ExpectIntEQ(wc_CompositeKey_Verify(key2, sig, sigSz, NULL, 0, msg,
        sizeof(msg), &res), 0);
    ExpectIntEQ(res, 1);

#ifdef HAVE_ECC
    /* The same key with its ECDSA point compressed, and with the other Y. */
    ExpectIntEQ(wc_CompositeTypeGetInfo(type, &info), 0);
    if (EXPECT_SUCCESS() && (info.secondAlgo == WC_COMPOSITE_ALGO_ECDSA)) {
        len = bufSz - 1 - 2 * info.secondKeySz;
        buf[len] = (byte)(ECC_POINT_COMP_EVEN | (buf[bufSz - 1] & 0x01));
        bufSz = len + 1 + info.secondKeySz;
    #ifdef HAVE_COMP_KEY
        ExpectIntEQ(wc_CompositeKey_ImportPublic(key2, buf, bufSz), 0);
        res = 0;
        ExpectIntEQ(wc_CompositeKey_Verify(key2, sig, sigSz, NULL, 0, msg,
            sizeof(msg), &res), 0);
        ExpectIntEQ(res, 1);
        ExpectIntEQ(wc_CompositeKey_CheckPubKey(key, buf, bufSz), 0);
        buf[len] ^= 0x01;
        ExpectIntEQ(wc_CompositeKey_ImportPublic(key2, buf, bufSz), 0);
        res = 1;
        ExpectIntEQ(wc_CompositeKey_Verify(key2, sig, sigSz, NULL, 0, msg,
            sizeof(msg), &res), 0);
        ExpectIntEQ(res, 0);
        /* An X of all ones is not below the field prime. */
        XMEMSET(buf + len + 1, 0xFF, info.secondKeySz);
        ExpectIntLT(wc_CompositeKey_ImportPublic(key2, buf, bufSz), 0);
        ExpectIntEQ(wc_CompositeKey_CheckPubKey(key, buf, bufSz),
            WC_NO_ERR_TRACE(PUBLIC_KEY_E));
    #else
        ExpectIntEQ(wc_CompositeKey_ImportPublic(key2, buf, bufSz),
            WC_NO_ERR_TRACE(NOT_COMPILED_IN));
        ExpectIntEQ(wc_CompositeKey_CheckPubKey(key, buf, bufSz),
            WC_NO_ERR_TRACE(PUBLIC_KEY_E));
    #endif
    }
#endif

    /* The exported private key signs in a second key. */
    bufSz = TEST_COMP_BUF_SZ;
    ExpectIntEQ(wc_CompositeKey_ExportPrivate(key, buf, &bufSz), 0);
    ExpectIntEQ(wc_CompositeKey_GetPrivLen(key, &len), 0);
    ExpectIntEQ(len, bufSz);
    ExpectIntLE(len, WC_COMPOSITE_MAX_PRIV_SZ);
    ExpectIntEQ(wc_CompositeKey_ImportPrivate(key2, buf, bufSz), 0);
    sigSz = maxSz;
    ExpectIntEQ(wc_CompositeKey_Sign(key2, NULL, 0, sig, &sigSz, msg,
        sizeof(msg), rng), 0);
    res = 0;
    ExpectIntEQ(wc_CompositeKey_Verify(key, sig, sigSz, NULL, 0, msg,
        sizeof(msg), &res), 0);
    ExpectIntEQ(res, 1);

    /* The row's OID round-trips through SPKI and PKCS #8 untyped. */
    wc_CompositeKey_Free(key2);
    ExpectIntGT(ret = wc_CompositeKey_PublicKeyToDer(key, buf,
        TEST_COMP_BUF_SZ, 1), 0);
    ExpectIntEQ(wc_CompositeKey_PublicKeyDecode(key2, buf, (word32)ret,
        &idx), 0);
    ExpectIntEQ(wc_CompositeKey_GetType(key2), type);
#ifdef HAVE_PKCS8
    wc_CompositeKey_Free(key2);
    idx = 0;
    ExpectIntGT(ret = wc_CompositeKey_PrivateKeyToDer(key, buf,
        TEST_COMP_BUF_SZ), 0);
    ExpectIntEQ(wc_CompositeKey_PrivateKeyDecode(key2, buf, (word32)ret,
        &idx), 0);
    ExpectIntEQ(wc_CompositeKey_GetType(key2), type);
#endif

    test_comp_delete(key2);
    test_comp_delete(key);
    XFREE(buf, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(sig, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    return EXPECT_RESULT();
}
#endif

int test_wc_composite_roundtrip(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_HAVE_COMPOSITE_SIG) && defined(WC_COMPOSITE_SIGN) && \
    defined(WC_COMPOSITE_VERIFY)
    WC_RNG rng;
    int type;

    XMEMSET(&rng, 0, sizeof(rng));
    ExpectIntEQ(wc_InitRng(&rng), 0);
    for (type = wc_CompositeTypeNext(WC_COMPOSITE_NONE);
            type != WC_COMPOSITE_NONE; type = wc_CompositeTypeNext(type)) {
        if (test_comp_can_make(type)) {
            ExpectIntEQ(test_comp_roundtrip_type(type, &rng), TEST_SUCCESS);
        }
    }
    wc_FreeRng(&rng);
#endif
    return EXPECT_RESULT();
}

int test_wc_composite_sizes(void)
{
    EXPECT_DECLS;
#ifdef WOLFSSL_HAVE_COMPOSITE_SIG
    wc_CompositeKey* key = NULL;
    wc_CompositeInfo info;
    word32 len = 0;
    int type;

    ExpectIntEQ(wc_CompositeKey_GetSigLen(NULL, &len),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    for (type = wc_CompositeTypeNext(WC_COMPOSITE_NONE);
            type != WC_COMPOSITE_NONE; type = wc_CompositeTypeNext(type)) {
        ExpectNotNull(key = test_comp_new(type));
        ExpectIntEQ(wc_CompositeTypeGetInfo(type, &info), 0);
        ExpectIntEQ(wc_CompositeKey_GetSigLen(key, &len), 0);
        ExpectIntEQ(len, info.maxSigSz);
        ExpectIntLE(len, WC_COMPOSITE_MAX_SIG_SZ);
        ExpectIntEQ(wc_CompositeKey_GetSigLen(key, NULL),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        test_comp_delete(key);
        key = NULL;
    }
#ifdef WC_COMPOSITE_HAVE_MLDSA44_ECDSA_P256_SHA256
    ExpectIntEQ(wc_CompositeTypeGetInfo(WC_COMPOSITE_MLDSA44_ECDSA_P256_SHA256,
        &info), 0);
    ExpectIntEQ(info.maxSigSz, WC_MLDSA_44_SIG_SIZE + wc_ecc_sig_size_calc(32));
    ExpectIntEQ(info.firstKeySz, WC_MLDSA_44_KEY_SIZE);
    ExpectIntEQ(info.secondKeySz, 32);
#endif
#ifdef WC_COMPOSITE_HAVE_MLDSA87_ECDSA_P521_SHA512
    ExpectIntEQ(wc_CompositeTypeGetInfo(WC_COMPOSITE_MLDSA87_ECDSA_P521_SHA512,
        &info), 0);
    ExpectIntEQ(info.maxSigSz, WC_MLDSA_87_SIG_SIZE + wc_ecc_sig_size_calc(66));
    ExpectIntEQ(info.secondKeySz, 66);
#endif
#ifdef WC_COMPOSITE_HAVE_MLDSA87_RSA4096_PSS_SHA512
    ExpectIntEQ(wc_CompositeTypeGetInfo(WC_COMPOSITE_MLDSA87_RSA4096_PSS_SHA512,
        &info), 0);
    ExpectIntEQ(info.maxSigSz, WC_MLDSA_87_SIG_SIZE + 512);
    ExpectIntEQ(info.firstKeySz, WC_MLDSA_87_KEY_SIZE);
    ExpectIntEQ(info.secondKeySz, 512);
#endif
#endif
    return EXPECT_RESULT();
}

#ifdef WOLFSSL_HAVE_COMPOSITE_SIG
/* The RFC name ends in the PH(M) algorithm. */
static int test_comp_name_ph(const char* name)
{
    size_t len = (name != NULL) ? XSTRLEN(name) : 0;

    if ((len > 7) && (XSTRCMP(name + len - 7, "-SHA256") == 0)) {
        return WC_HASH_TYPE_SHA256;
    }
    if ((len > 7) && (XSTRCMP(name + len - 7, "-SHA512") == 0)) {
        return WC_HASH_TYPE_SHA512;
    }
    if ((len > 9) && (XSTRCMP(name + len - 9, "-SHAKE256") == 0)) {
        return WC_HASH_TYPE_SHAKE256;
    }
    return WC_HASH_TYPE_NONE;
}
#endif

int test_wc_composite_names(void)
{
    EXPECT_DECLS;
#ifdef WOLFSSL_HAVE_COMPOSITE_SIG
    const char* name = NULL;
    wc_CompositeInfo info;
    int type;
    int prev = WC_COMPOSITE_NONE;

    /* Next walks the compiled types in increasing order. */
    for (type = wc_CompositeTypeNext(WC_COMPOSITE_NONE);
            type != WC_COMPOSITE_NONE; type = wc_CompositeTypeNext(type)) {
        ExpectIntGT(type, prev);
        ExpectIntLE(type, WC_COMPOSITE_TYPE_MAX);
        ExpectNotNull(name = wc_CompositeTypeToName(type));
        ExpectIntEQ(wc_CompositeTypeFromName(name), type);
        ExpectIntEQ(wc_CompositeTypeGetInfo(type, &info), 0);
        ExpectIntEQ(info.firstAlgo, WC_COMPOSITE_ALGO_MLDSA);
        ExpectIntEQ(info.phType, test_comp_name_ph(name));
        ExpectIntEQ(wc_CompositeTypeFromOid(wc_CompositeTypeToOid(type)),
            type);
        prev = type;
    }
    ExpectIntGT(prev, WC_COMPOSITE_NONE);
    ExpectIntEQ(wc_CompositeTypeNext(11), WC_COMPOSITE_NONE);
    ExpectIntEQ(wc_CompositeTypeGetInfo(WC_COMPOSITE_NONE, &info),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_CompositeTypeGetInfo(prev, NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
#ifdef WC_COMPOSITE_HAVE_MLDSA87_ED448_SHAKE256
    ExpectStrEQ(wc_CompositeTypeToName(WC_COMPOSITE_MLDSA87_ED448_SHAKE256),
        "MLDSA87-Ed448-SHAKE256");
    ExpectIntEQ(wc_CompositeTypeGetInfo(WC_COMPOSITE_MLDSA87_ED448_SHAKE256,
        &info), 0);
    ExpectIntEQ(info.firstParam, WC_ML_DSA_87);
    ExpectIntEQ(info.secondAlgo, WC_COMPOSITE_ALGO_ED448);
    ExpectIntEQ(info.phType, WC_HASH_TYPE_SHAKE256);
#endif
    ExpectNull(wc_CompositeTypeToName(WC_COMPOSITE_NONE));
    ExpectNull(wc_CompositeTypeToName(11));
    ExpectIntEQ(wc_CompositeTypeFromName(NULL), WC_COMPOSITE_NONE);
    ExpectIntEQ(wc_CompositeTypeToOid(WC_COMPOSITE_NONE), 0);
    ExpectIntEQ(wc_CompositeTypeFromOid(ML_DSA_65k), WC_COMPOSITE_NONE);
#ifdef WC_COMPOSITE_HAVE_MLDSA65_ECDSA_P256_SHA512
    ExpectIntEQ(wc_CompositeTypeToOid(WC_COMPOSITE_MLDSA65_ECDSA_P256_SHA512),
        MLDSA65_ECDSA_P256_SHA512k);
#endif
    ExpectIntEQ(wc_CompositeTypeFromName("MLDSA65-ECDSA-BP256-SHA512"),
        WC_COMPOSITE_NONE);
#endif
    return EXPECT_RESULT();
}

#if defined(WOLFSSL_HAVE_COMPOSITE_SIG) && defined(WC_COMPOSITE_SIGN) && \
    defined(WC_COMPOSITE_VERIFY)
static int test_comp_bad_args_type(int type, WC_RNG* rng)
{
    EXPECT_DECLS;
    static const byte msg[] = "msg";
    wc_CompositeKey* key = NULL;
    wc_CompositeKey* pubKey = NULL;
    byte* sig = NULL;
    byte* buf = NULL;
    byte ph[64];
    word32 phSz = 0;
    word32 maxSz = 0;
    word32 sigSz = 0;
    word32 bufSz = 0;
    word32 pubSz = 0;
    word32 len = 0;
    int res = 0;

    ExpectNotNull(key = test_comp_new(type));
    ExpectNotNull(pubKey = test_comp_new(type));
    ExpectNotNull(sig = (byte*)XMALLOC(TEST_COMP_BUF_SZ, NULL,
        DYNAMIC_TYPE_TMP_BUFFER));
    ExpectNotNull(buf = (byte*)XMALLOC(TEST_COMP_BUF_SZ, NULL,
        DYNAMIC_TYPE_TMP_BUFFER));

    /* Nothing is usable before a key is set. */
    ExpectIntEQ(wc_CompositeKey_GetPubLen(key, &len),
        WC_NO_ERR_TRACE(MISSING_KEY));
    ExpectIntEQ(wc_CompositeKey_GetPrivLen(key, &len),
        WC_NO_ERR_TRACE(MISSING_KEY));
    ExpectIntEQ(wc_CompositeKey_CheckKey(key), WC_NO_ERR_TRACE(MISSING_KEY));
    bufSz = TEST_COMP_BUF_SZ;
    ExpectIntEQ(wc_CompositeKey_ExportPublic(key, buf, &bufSz),
        WC_NO_ERR_TRACE(MISSING_KEY));
    ExpectIntEQ(wc_CompositeKey_ExportPrivate(key, buf, &bufSz),
        WC_NO_ERR_TRACE(MISSING_KEY));
    ExpectIntEQ(wc_CompositeKey_Verify(key, sig, 1, NULL, 0, msg,
        sizeof(msg), &res), WC_NO_ERR_TRACE(MISSING_KEY));
    ExpectIntEQ(wc_CompositeKey_CheckPubKey(key, buf, TEST_COMP_BUF_SZ),
        WC_NO_ERR_TRACE(MISSING_KEY));
    ExpectIntEQ(wc_CompositeKey_CheckPubKey(key, NULL, 0),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    ExpectIntEQ(wc_CompositeKey_MakeKey(key, NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    /* SetType on a key with key material empties it. */
    ExpectIntEQ(test_comp_make(key, type, rng), 0);
    ExpectIntEQ(wc_CompositeKey_SetType(key, type), 0);
    ExpectIntEQ(wc_CompositeKey_GetType(key), type);
    ExpectIntEQ(wc_CompositeKey_GetPubLen(key, &len),
        WC_NO_ERR_TRACE(MISSING_KEY));
    ExpectIntEQ(wc_CompositeKey_GetPrivLen(key, &len),
        WC_NO_ERR_TRACE(MISSING_KEY));

    ExpectIntEQ(test_comp_make(key, type, rng), 0);
    ExpectIntEQ(wc_CompositeKey_GetSigLen(key, &maxSz), 0);
    ExpectIntEQ(wc_CompositeKey_GetPubLen(key, &pubSz), 0);
    /* A public key shorter than the ML-DSA one does not match. */
    ExpectIntEQ(wc_CompositeKey_CheckPubKey(key, buf, 1),
        WC_NO_ERR_TRACE(PUBLIC_KEY_E));

    /* Export: NULL arguments, and a short buffer reports the size. */
    bufSz = TEST_COMP_BUF_SZ;
    ExpectIntEQ(wc_CompositeKey_ExportPublic(NULL, buf, &bufSz),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_CompositeKey_ExportPublic(key, NULL, &bufSz),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_CompositeKey_ExportPublic(key, buf, NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    bufSz = pubSz - 1;
    ExpectIntEQ(wc_CompositeKey_ExportPublic(key, buf, &bufSz),
        WC_NO_ERR_TRACE(BUFFER_E));
    ExpectIntEQ(bufSz, pubSz);
    ExpectIntEQ(wc_CompositeKey_GetPrivLen(key, &len), 0);
    bufSz = len - 1;
    ExpectIntEQ(wc_CompositeKey_ExportPrivate(key, buf, &bufSz),
        WC_NO_ERR_TRACE(BUFFER_E));
    ExpectIntEQ(bufSz, len);
    ExpectIntEQ(wc_CompositeKey_ExportPrivate(NULL, buf, &bufSz),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_CompositeKey_ExportPrivate(key, NULL, &bufSz),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_CompositeKey_ExportPrivate(key, buf, NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_CompositeKey_GetPubLen(NULL, &len),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_CompositeKey_GetPubLen(key, NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_CompositeKey_GetPrivLen(NULL, &len),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_CompositeKey_GetPrivLen(key, NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_CompositeKey_CheckKey(NULL), WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    /* Sign arguments. */
    sigSz = maxSz;
    ExpectIntEQ(wc_CompositeKey_Sign(NULL, NULL, 0, sig, &sigSz, msg,
        sizeof(msg), rng), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_CompositeKey_Sign(key, NULL, 1, sig, &sigSz, msg,
        sizeof(msg), rng), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_CompositeKey_Sign(key, NULL, 0, sig, &sigSz, NULL, 1, rng),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_CompositeKey_Sign(key, NULL, 0, NULL, &sigSz, msg,
        sizeof(msg), rng), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_CompositeKey_Sign(key, NULL, 0, sig, NULL, msg, sizeof(msg),
        rng), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_CompositeKey_Sign(key, NULL, 0, sig, &sigSz, msg,
        sizeof(msg), NULL), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    sigSz = maxSz - 1;
    ExpectIntEQ(wc_CompositeKey_Sign(key, NULL, 0, sig, &sigSz, msg,
        sizeof(msg), rng), WC_NO_ERR_TRACE(BUFFER_E));
    phSz = sizeof(ph);
    ExpectIntEQ(wc_CompositeTypePreHash(type, msg, sizeof(msg), ph, &phSz,
        NULL, INVALID_DEVID), 0);
    sigSz = maxSz;
    ExpectIntEQ(wc_CompositeKey_SignPreHash(key, NULL, 0, sig, &sigSz, NULL,
        phSz, rng), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_CompositeKey_SignPreHash(key, NULL, 0, sig, &sigSz, ph,
        phSz - 1, rng), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_CompositeKey_SignPreHash(NULL, NULL, 0, sig, &sigSz, ph,
        phSz, rng), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_CompositeKey_Sign(key, NULL, 0, sig, &sigSz, NULL, 0, rng),
        0);

    /* Verify arguments; a signature that cannot split is rejected. */
    ExpectIntEQ(wc_CompositeKey_Verify(NULL, sig, sigSz, NULL, 0, NULL, 0,
        &res), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_CompositeKey_Verify(key, NULL, sigSz, NULL, 0, NULL, 0,
        &res), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_CompositeKey_Verify(key, sig, sigSz, NULL, 1, NULL, 0,
        &res), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_CompositeKey_Verify(key, sig, sigSz, NULL, 0, NULL, 1,
        &res), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_CompositeKey_Verify(key, sig, sigSz, NULL, 0, NULL, 0,
        NULL), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_CompositeKey_Verify(key, sig, sigSz, NULL, 0, NULL, 0,
        &res), 0);
    ExpectIntEQ(res, 1);
    ExpectIntEQ(wc_CompositeKey_Verify(key, sig, 1, NULL, 0, NULL, 0, &res),
        WC_NO_ERR_TRACE(SIG_VERIFY_E));
    ExpectIntEQ(res, 0);
    res = 1;
    ExpectIntEQ(wc_CompositeKey_Verify(key, sig, maxSz + 1, NULL, 0, NULL, 0,
        &res), WC_NO_ERR_TRACE(SIG_VERIFY_E));
    ExpectIntEQ(res, 0);
    ExpectIntEQ(wc_CompositeKey_VerifyPreHash(key, sig, sigSz, NULL, 0, NULL,
        phSz, &res), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_CompositeKey_VerifyPreHash(key, sig, sigSz, NULL, 0, ph,
        phSz + 1, &res), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_CompositeKey_VerifyPreHash(NULL, sig, sigSz, NULL, 0, ph,
        phSz, &res), WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    /* A public-only key cannot sign. */
    bufSz = TEST_COMP_BUF_SZ;
    ExpectIntEQ(wc_CompositeKey_ExportPublic(key, buf, &bufSz), 0);
    ExpectIntEQ(wc_CompositeKey_ImportPublic(pubKey, buf, bufSz), 0);
    sigSz = maxSz;
    ExpectIntEQ(wc_CompositeKey_Sign(pubKey, NULL, 0, sig, &sigSz, msg,
        sizeof(msg), rng), WC_NO_ERR_TRACE(MISSING_KEY));
    ExpectIntEQ(wc_CompositeKey_ExportPrivate(pubKey, buf, &bufSz),
        WC_NO_ERR_TRACE(MISSING_KEY));
#ifdef HAVE_PKCS8
    ExpectIntEQ(wc_CompositeKey_PrivateKeyToDer(pubKey, buf,
        TEST_COMP_BUF_SZ), WC_NO_ERR_TRACE(MISSING_KEY));
#endif

    /* Import: NULL arguments and lengths that cannot split. */
    ExpectIntEQ(wc_CompositeKey_ImportPublic(NULL, buf, bufSz),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_CompositeKey_ImportPublic(pubKey, NULL, bufSz),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_CompositeKey_ImportPublic(pubKey, buf, 1),
        WC_NO_ERR_TRACE(BUFFER_E));
    ExpectIntEQ(wc_CompositeKey_ImportPrivate(NULL, buf, bufSz),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_CompositeKey_ImportPrivate(pubKey, NULL, bufSz),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_CompositeKey_ImportPrivate(pubKey, buf,
        MLDSA_SEED_SZ), WC_NO_ERR_TRACE(BUFFER_E));
    /* A rejected length leaves the key as it was. */
    ExpectIntEQ(wc_CompositeKey_GetPubLen(pubKey, &len), 0);

    test_comp_delete(pubKey);
    test_comp_delete(key);
    XFREE(buf, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(sig, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    return EXPECT_RESULT();
}
#endif

int test_wc_composite_bad_args(void)
{
    EXPECT_DECLS;
#ifdef WOLFSSL_HAVE_COMPOSITE_SIG
    wc_CompositeKey* key = NULL;
#ifndef WC_NO_CONSTRUCTORS
    wc_CompositeKey* newKey = NULL;
#endif
    int first = wc_CompositeTypeNext(WC_COMPOSITE_NONE);
    int second = wc_CompositeTypeNext(first);
    word32 idx = 0;
    byte ph[64];
    word32 phSz = 0;
    word32 len = 0;
#ifdef WC_COMPOSITE_VERIFY
    int res = 0;
#endif
#ifdef WC_COMPOSITE_SIGN
    WC_RNG rng;
#endif
#if defined(WC_COMPOSITE_SIGN) && defined(WC_COMPOSITE_VERIFY)
    int type;
#endif
#ifdef WOLF_PRIVATE_KEY_ID
    byte id[WC_COMPOSITE_MAX_ID_LEN + 1];
    char label[WC_COMPOSITE_MAX_LABEL_LEN + 2];
#endif

    XMEMSET(ph, 0, sizeof(ph));
#ifdef WC_COMPOSITE_SIGN
    XMEMSET(&rng, 0, sizeof(rng));
#endif
    ExpectNotNull(key = (wc_CompositeKey*)XMALLOC(sizeof(*key), NULL,
        DYNAMIC_TYPE_TMP_BUFFER));
    ExpectIntEQ(wc_CompositeKey_Init(NULL, NULL, INVALID_DEVID),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_CompositeKey_Init(key, NULL, INVALID_DEVID), 0);
    /* An untyped key has no type and takes no key material. */
    ExpectIntEQ(wc_CompositeKey_GetType(key), WC_COMPOSITE_NONE);
    ExpectIntEQ(wc_CompositeKey_GetType(NULL), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_CompositeKey_ImportPublic(key, (const byte*)"", 0),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_CompositeKey_PublicKeyToDer(key, NULL, 0, 1),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_CompositeKey_CheckPubKey(key, (const byte*)"", 0),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_CompositeKey_PublicKeyDecode(NULL, (const byte*)"", 0,
        &idx), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
#ifdef WC_COMPOSITE_SIGN
#ifdef HAVE_PKCS8
    ExpectIntEQ(wc_CompositeKey_PrivateKeyToDer(key, NULL, 0),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
#endif
    ExpectIntEQ(wc_CompositeKey_PrivateKeyDecode(key, NULL, 0, &idx),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
#endif
    ExpectIntEQ(wc_CompositeKey_GetSigLen(key, &len),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_CompositeKey_GetPubLen(key, &len),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    len = sizeof(ph);
    ExpectIntEQ(wc_CompositeKey_ExportPublic(key, ph, &len),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
#ifdef WC_COMPOSITE_VERIFY
    ExpectIntEQ(wc_CompositeKey_Verify(key, ph, sizeof(ph), NULL, 0, NULL, 0,
        &res), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
#endif
#ifdef WC_COMPOSITE_SIGN
    ExpectIntEQ(wc_CompositeKey_GetPrivLen(key, &len),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    len = sizeof(ph);
    ExpectIntEQ(wc_CompositeKey_ExportPrivate(key, ph, &len),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_CompositeKey_ImportPrivate(key, ph, sizeof(ph)),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_CompositeKey_CheckKey(key), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_CompositeKey_MakeKey(NULL, &rng),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_CompositeKey_MakeKey(key, &rng),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    len = sizeof(ph);
    ExpectIntEQ(wc_CompositeKey_Sign(key, NULL, 0, ph, &len, NULL, 0, &rng),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
#endif
    /* NULL arguments and a start index past the input. */
    ExpectIntEQ(wc_CompositeKey_CheckPubKey(NULL, ph, 0),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_CompositeKey_PublicKeyToDer(NULL, NULL, 0, 1),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_CompositeKey_PublicKeyDecode(key, NULL, 0, &idx),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_CompositeKey_PublicKeyDecode(key, ph, 0, NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    idx = 1;
    ExpectIntEQ(wc_CompositeKey_PublicKeyDecode(key, ph, 0, &idx),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
#ifdef WC_COMPOSITE_SIGN
    ExpectIntEQ(wc_CompositeKey_PrivateKeyDecode(key, ph, 0, &idx),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    idx = 0;
    ExpectIntEQ(wc_CompositeKey_PrivateKeyDecode(NULL, ph, 0, &idx),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_CompositeKey_PrivateKeyDecode(key, ph, 0, NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
#ifdef HAVE_PKCS8
    ExpectIntEQ(wc_CompositeKey_PrivateKeyToDer(NULL, NULL, 0),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
#endif
#endif
    idx = 0;
    ExpectIntEQ(wc_CompositeKey_SetType(NULL, first),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_CompositeKey_SetType(key, WC_COMPOSITE_NONE),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_CompositeKey_GetType(key), WC_COMPOSITE_NONE);
    ExpectIntEQ(wc_CompositeKey_SetType(key, first), 0);
    ExpectIntEQ(wc_CompositeKey_GetType(key), first);
    if (second != WC_COMPOSITE_NONE) {
        ExpectIntEQ(wc_CompositeKey_SetType(key, second), 0);
        ExpectIntEQ(wc_CompositeKey_GetType(key), second);
    }
    /* Free leaves an untyped key; freeing twice is safe. */
    wc_CompositeKey_Free(key);
    ExpectIntEQ(wc_CompositeKey_GetType(key), WC_COMPOSITE_NONE);
    wc_CompositeKey_Free(key);
    wc_CompositeKey_Free(NULL);

#ifdef WOLF_PRIVATE_KEY_ID
    /* An id up to WC_COMPOSITE_MAX_ID_LEN, or none, is taken. */
    XMEMSET(id, 0x11, sizeof(id));
    ExpectIntEQ(wc_CompositeKey_InitId(NULL, first, id, 1, NULL,
        INVALID_DEVID), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_CompositeKey_InitId(key, first, NULL, 1, NULL,
        INVALID_DEVID), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_CompositeKey_InitId(key, first, id, -1, NULL,
        INVALID_DEVID), WC_NO_ERR_TRACE(BUFFER_E));
    ExpectIntEQ(wc_CompositeKey_InitId(key, first, id,
        WC_COMPOSITE_MAX_ID_LEN + 1, NULL, INVALID_DEVID),
        WC_NO_ERR_TRACE(BUFFER_E));
    ExpectIntEQ(wc_CompositeKey_InitId(key, first, NULL, 0, NULL,
        INVALID_DEVID), 0);
    wc_CompositeKey_Free(key);
    ExpectIntEQ(wc_CompositeKey_InitId(key, first, id,
        WC_COMPOSITE_MAX_ID_LEN, NULL, INVALID_DEVID), 0);
    wc_CompositeKey_Free(key);

    /* A label of 1 to WC_COMPOSITE_MAX_LABEL_LEN characters is taken. */
    XMEMSET(label, 'a', sizeof(label) - 1);
    label[sizeof(label) - 1] = '\0';
    ExpectIntEQ(wc_CompositeKey_InitLabel(NULL, first, "a", NULL,
        INVALID_DEVID), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_CompositeKey_InitLabel(key, first, NULL, NULL,
        INVALID_DEVID), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_CompositeKey_InitLabel(key, WC_COMPOSITE_NONE, "a", NULL,
        INVALID_DEVID), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_CompositeKey_InitLabel(key, first, label, NULL,
        INVALID_DEVID), WC_NO_ERR_TRACE(BUFFER_E));
    ExpectIntEQ(wc_CompositeKey_InitLabel(key, first, label + 1, NULL,
        INVALID_DEVID), 0);
    wc_CompositeKey_Free(key);
#endif
    XFREE(key, NULL, DYNAMIC_TYPE_TMP_BUFFER);

#ifndef WC_NO_CONSTRUCTORS
    ExpectNotNull(newKey = wc_CompositeKey_New(NULL, INVALID_DEVID));
    ExpectIntEQ(wc_CompositeKey_GetType(newKey), WC_COMPOSITE_NONE);
    ExpectIntEQ(wc_CompositeKey_SetType(newKey, first), 0);
    ExpectIntEQ(wc_CompositeKey_Delete(newKey, &newKey), 0);
    ExpectNull(newKey);
    ExpectIntEQ(wc_CompositeKey_Delete(NULL, NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
#endif

    /* A short PH buffer gets BUFFER_E and the size it needs. */
    phSz = 1;
    ExpectIntEQ(wc_CompositeTypePreHash(first, ph, 0, ph, &phSz, NULL,
        INVALID_DEVID), WC_NO_ERR_TRACE(BUFFER_E));
    ExpectIntGT(phSz, 1);
    ExpectIntEQ(wc_CompositeTypePreHash(WC_COMPOSITE_NONE, ph, 0, ph, &phSz,
        NULL, INVALID_DEVID), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_CompositeTypePreHash(first, NULL, 1, ph, &phSz, NULL,
        INVALID_DEVID), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_CompositeTypePreHash(first, ph, 0, NULL, &phSz, NULL,
        INVALID_DEVID), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_CompositeTypePreHash(first, ph, 0, ph, NULL, NULL,
        INVALID_DEVID), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_CompositeTypePreHash(first, NULL, 0, ph, &phSz, NULL,
        INVALID_DEVID), 0);

#if defined(WC_COMPOSITE_SIGN) && defined(WC_COMPOSITE_VERIFY)
    ExpectIntEQ(wc_InitRng(&rng), 0);
    for (type = first; type != WC_COMPOSITE_NONE;
            type = wc_CompositeTypeNext(type)) {
        if (test_comp_can_make(type)) {
            ExpectIntEQ(test_comp_bad_args_type(type, &rng), TEST_SUCCESS);
        }
    }
    wc_FreeRng(&rng);
#endif
#endif
    return EXPECT_RESULT();
}

#if defined(TEST_COMP_KAT_ROWS) && defined(WC_COMPOSITE_SIGN)
/* Import into a fresh key of the given type and return the result. */
static int test_comp_import(int type, int priv, const byte* in, word32 inSz)
{
    wc_CompositeKey* key = test_comp_new(type);
    int ret;

    if (key == NULL) {
        return MEMORY_E;
    }
    if (priv) {
        ret = wc_CompositeKey_ImportPrivate(key, in, inSz);
    }
    else {
        ret = wc_CompositeKey_ImportPublic(key, in, inSz);
    }
    /* Flag a failed import that left key material or lost the type. */
    if ((ret != 0) &&
            ((wc_CompositeKey_GetPubLen(key, (word32*)&inSz) !=
              WC_NO_ERR_TRACE(MISSING_KEY)) ||
             (wc_CompositeKey_GetType(key) != type))) {
        ret = WC_FAILURE;
    }
    test_comp_delete(key);
    return ret;
}
#endif

#if defined(TEST_COMP_KAT_ROWS) && defined(WC_COMPOSITE_SIGN) && \
    defined(WC_COMPOSITE_VERIFY) && \
    defined(WC_COMPOSITE_HAVE_MLDSA44_RSA2048_PKCS15_SHA256)
    #define TEST_COMP_BAD_SIGS
/* Signatures with wrong ML-DSA hints or a wrong RSA PKCS #1 v1.5 payload. */
static int test_comp_bad_sigs(void)
{
    EXPECT_DECLS;
    static const byte msg[] = "msg";
    const int type = WC_COMPOSITE_MLDSA44_RSA2048_PKCS15_SHA256;
    wc_CompositeKey* key = NULL;
    byte* sig = NULL;
    byte* sig2 = NULL;
    word32 sigSz = TEST_COMP_BUF_SZ;
    word32 sig2Sz = TEST_COMP_BUF_SZ;
    word32 idx = 0;
    int res = 0;
    WC_RNG rng;
    RsaKey rsa;

    XMEMSET(&rng, 0, sizeof(rng));
    XMEMSET(&rsa, 0, sizeof(rsa));
    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectIntEQ(wc_InitRsaKey(&rsa, NULL), 0);
    ExpectNotNull(sig = (byte*)XMALLOC(TEST_COMP_BUF_SZ, NULL,
        DYNAMIC_TYPE_TMP_BUFFER));
    ExpectNotNull(sig2 = (byte*)XMALLOC(TEST_COMP_BUF_SZ, NULL,
        DYNAMIC_TYPE_TMP_BUFFER));
    ExpectNotNull(key = test_comp_new(type));
    ExpectIntEQ(test_comp_make(key, type, &rng), 0);
    ExpectIntEQ(wc_CompositeKey_Sign(key, NULL, 0, sig, &sigSz, msg,
        sizeof(msg), &rng), 0);
    ExpectIntEQ(wc_CompositeKey_Sign(key, NULL, 0, sig2, &sig2Sz, msg,
        sizeof(msg) - 1, &rng), 0);
    ExpectIntEQ(sig2Sz, WC_MLDSA_44_SIG_SIZE + 256);

    /* The RSA signature of another message gives res 0. */
    if (EXPECT_SUCCESS()) {
        XMEMCPY(sig2, sig, WC_MLDSA_44_SIG_SIZE);
    }
    res = 1;
    ExpectIntEQ(wc_CompositeKey_Verify(key, sig2, sig2Sz, NULL, 0, msg,
        sizeof(msg), &res), 0);
    ExpectIntEQ(res, 0);

    /* An RSA signature of a payload shorter than the DigestInfo gives res 0. */
    ExpectIntEQ(wc_RsaPrivateKeyDecode(client_key_der_2048, &idx, &rsa,
        sizeof_client_key_der_2048), 0);
    ExpectIntEQ(wc_RsaSSL_Sign(msg, sizeof(msg), sig2 + WC_MLDSA_44_SIG_SIZE,
        256, &rsa, &rng), 256);
    res = 1;
    ExpectIntEQ(wc_CompositeKey_Verify(key, sig2, sig2Sz, NULL, 0, msg,
        sizeof(msg), &res), 0);
    ExpectIntEQ(res, 0);

    /* A last ML-DSA hint count over omega gives SIG_VERIFY_E. */
    if (EXPECT_SUCCESS()) {
        sig[WC_MLDSA_44_SIG_SIZE - 1] = 0xff;
    }
    res = 1;
    ExpectIntEQ(wc_CompositeKey_Verify(key, sig, sigSz, NULL, 0, msg,
        sizeof(msg), &res), WC_NO_ERR_TRACE(SIG_VERIFY_E));
    ExpectIntEQ(res, 0);

    test_comp_delete(key);
    XFREE(sig2, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(sig, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    wc_FreeRsaKey(&rsa);
    wc_FreeRng(&rng);
    return EXPECT_RESULT();
}
#endif

int test_wc_composite_bad_keys(void)
{
    EXPECT_DECLS;
#if defined(TEST_COMP_KAT_ROWS) && defined(WC_COMPOSITE_SIGN)
    byte* buf = NULL;
    word32 sz;
#if defined(WC_COMPOSITE_HAVE_MLDSA65_ECDSA_P256_SHA512) && \
    defined(WC_COMPOSITE_P384)
    WC_RNG rng;
    ecc_key ecc;
    int derSz = 0;
#endif

    ExpectNotNull(buf = (byte*)XMALLOC(TEST_COMP_BUF_SZ, NULL,
        DYNAMIC_TYPE_TMP_BUFFER));
    if (buf != NULL) {
        XMEMSET(buf, 0x5a, TEST_COMP_BUF_SZ);
    }

#ifdef WC_COMPOSITE_HAVE_MLDSA65_RSA3072_PSS_SHA512
    /* An RSA key of the wrong size, and trailing data after the key. */
    sz = MLDSA_SEED_SZ;
    if (buf != NULL) {
        XMEMCPY(buf + sz, client_key_der_2048, sizeof_client_key_der_2048);
    }
    ExpectIntEQ(test_comp_import(WC_COMPOSITE_MLDSA65_RSA3072_PSS_SHA512, 1,
        buf, sz + sizeof_client_key_der_2048), WC_NO_ERR_TRACE(WC_KEY_SIZE_E));
    ExpectIntEQ(test_comp_import(WC_COMPOSITE_MLDSA65_RSA3072_PSS_SHA512, 1,
        buf, sz + sizeof_client_key_der_2048 + 1),
        WC_NO_ERR_TRACE(ASN_PARSE_E));
    if (buf != NULL) {
        XMEMCPY(buf + WC_MLDSA_65_PUB_KEY_SIZE, client_keypub_der_2048 + 24,
            sizeof_client_keypub_der_2048 - 24);
    }
    ExpectIntEQ(test_comp_import(WC_COMPOSITE_MLDSA65_RSA3072_PSS_SHA512, 0,
        buf, WC_MLDSA_65_PUB_KEY_SIZE + sizeof_client_keypub_der_2048 - 24),
        WC_NO_ERR_TRACE(WC_KEY_SIZE_E));
    ExpectIntEQ(test_comp_import(WC_COMPOSITE_MLDSA65_RSA3072_PSS_SHA512, 0,
        buf, WC_MLDSA_65_PUB_KEY_SIZE + sizeof_client_keypub_der_2048 - 23),
        WC_NO_ERR_TRACE(ASN_PARSE_E));
    /* A SubjectPublicKeyInfo is not an RSAPublicKey. */
    if (buf != NULL) {
        XMEMCPY(buf + WC_MLDSA_65_PUB_KEY_SIZE, client_keypub_der_3072,
            sizeof_client_keypub_der_3072);
    }
    ExpectIntEQ(test_comp_import(WC_COMPOSITE_MLDSA65_RSA3072_PSS_SHA512, 0,
        buf, WC_MLDSA_65_PUB_KEY_SIZE + sizeof_client_keypub_der_3072),
        WC_NO_ERR_TRACE(ASN_PARSE_E));
#endif

#ifdef WC_COMPOSITE_HAVE_MLDSA65_ECDSA_P256_SHA512
    /* A compressed point is not accepted. */
    if (buf != NULL) {
        buf[WC_MLDSA_65_PUB_KEY_SIZE] = 0x02;
    }
    ExpectIntEQ(test_comp_import(WC_COMPOSITE_MLDSA65_ECDSA_P256_SHA512, 0,
        buf, WC_MLDSA_65_PUB_KEY_SIZE + 65), WC_NO_ERR_TRACE(ECC_BAD_ARG_E));
    ExpectIntEQ(test_comp_import(WC_COMPOSITE_MLDSA65_ECDSA_P256_SHA512, 0,
        buf, WC_MLDSA_65_PUB_KEY_SIZE + 64), WC_NO_ERR_TRACE(BUFFER_E));
#ifdef WC_COMPOSITE_P384
    /* A P-384 private key in a P-256 composite. */
    XMEMSET(&ecc, 0, sizeof(ecc));
    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectIntEQ(wc_ecc_init(&ecc), 0);
    ExpectIntEQ(wc_ecc_make_key_ex(&rng, 48, &ecc, ECC_SECP384R1), 0);
    ExpectIntGT(derSz = wc_EccPrivateKeyToDer(&ecc,
        buf + MLDSA_SEED_SZ,
        TEST_COMP_BUF_SZ - MLDSA_SEED_SZ), 0);
    ExpectIntEQ(test_comp_import(WC_COMPOSITE_MLDSA65_ECDSA_P256_SHA512, 1,
        buf, MLDSA_SEED_SZ + (word32)derSz),
        WC_NO_ERR_TRACE(ECC_CURVE_OID_E));
    ExpectIntEQ(test_comp_import(WC_COMPOSITE_MLDSA65_ECDSA_P256_SHA512, 1,
        buf, MLDSA_SEED_SZ + (word32)derSz + 1),
        WC_NO_ERR_TRACE(ASN_PARSE_E));
#ifdef HAVE_PKCS8
    /* A PKCS #8 wrapper is not an ECPrivateKey. */
    sz = TEST_COMP_BUF_SZ - MLDSA_SEED_SZ;
    ExpectIntGT(wc_EccPrivateKeyToPKCS8(&ecc,
        buf + MLDSA_SEED_SZ, &sz), 0);
    ExpectIntEQ(test_comp_import(WC_COMPOSITE_MLDSA65_ECDSA_P256_SHA512, 1,
        buf, MLDSA_SEED_SZ + sz), WC_NO_ERR_TRACE(ASN_PARSE_E));
#endif
    wc_ecc_free(&ecc);
    wc_FreeRng(&rng);
#endif
#endif

#ifdef WC_COMPOSITE_HAVE_MLDSA44_ED25519_SHA512
    /* Raw Ed25519 keys have one length. */
    ExpectIntEQ(test_comp_import(WC_COMPOSITE_MLDSA44_ED25519_SHA512, 0,
        buf, WC_MLDSA_44_PUB_KEY_SIZE + 31), WC_NO_ERR_TRACE(BUFFER_E));
    ExpectIntEQ(test_comp_import(WC_COMPOSITE_MLDSA44_ED25519_SHA512, 1,
        buf, MLDSA_SEED_SZ + 33), WC_NO_ERR_TRACE(BUFFER_E));
#endif

#ifdef TEST_COMP_BAD_SIGS
    ExpectIntEQ(test_comp_bad_sigs(), TEST_SUCCESS);
#endif

    (void)sz;
    XFREE(buf, NULL, DYNAMIC_TYPE_TMP_BUFFER);
#endif
    return EXPECT_RESULT();
}

#if defined(TEST_COMP_CERTGEN) && defined(OPENSSL_EXTRA) && \
    defined(HAVE_PKCS8) && !defined(NO_BIO)
    #define TEST_COMP_OSSL
#endif

#ifdef TEST_COMP_OSSL
/* A key of the first, or the largest, row this build can make, as SPKI and
 * PKCS #8 DER. */
static int test_comp_ossl_key(int largest, wc_CompositeKey** k, int* type,
    WC_RNG* rng, byte* spki, int* spkiSz, byte* p8, int* p8Sz)
{
    EXPECT_DECLS;
    wc_CompositeInfo info;
    word32 maxSz = 0;
    int t;

    *type = WC_COMPOSITE_NONE;
    for (t = wc_CompositeTypeNext(WC_COMPOSITE_NONE); t != WC_COMPOSITE_NONE;
            t = wc_CompositeTypeNext(t)) {
        if (!test_comp_can_make(t) ||
                (wc_CompositeTypeGetInfo(t, &info) != 0)) {
            continue;
        }
        if ((*type == WC_COMPOSITE_NONE) ||
                (largest && (info.maxSigSz + info.secondKeySz > maxSz))) {
            *type = t;
            maxSz = info.maxSigSz + info.secondKeySz;
        }
    }
    ExpectNotNull(*k = test_comp_new(*type));
    ExpectIntEQ(test_comp_make(*k, *type, rng), 0);
    ExpectIntGT(*spkiSz = wc_CompositeKey_PublicKeyToDer(*k, spki,
        TEST_COMP_BUF_SZ, 1), 0);
    ExpectIntGT(*p8Sz = wc_CompositeKey_PrivateKeyToDer(*k, p8,
        TEST_COMP_BUF_SZ), 0);
    return EXPECT_RESULT();
}

/* A composite EVP_PKEY with no key, a truncated key or another row's OID
 * does not encode its public key. */
static int test_comp_ossl_bad_pkey(WOLFSSL_EVP_PKEY* pkey)
{
    EXPECT_DECLS;
    unsigned char* out = NULL;
    char* ptr = NULL;
    int sz = 0;
    int oid = 0;
    int i;

    ExpectNotNull(pkey);
    if (pkey != NULL) {
        ptr = pkey->pkey.ptr;
        sz = pkey->pkey_sz;
        oid = WOLFSSL_ATOMIC_LOAD(pkey->compositeOID);
    }
    for (i = 0; EXPECT_SUCCESS() && (pkey != NULL) && (i < 4); i++) {
        pkey->pkey.ptr = (i == 0) ? NULL : ptr;
        pkey->pkey_sz = (i == 1) ? 0 : (i == 2) ? sz - 1 : sz;
        WOLFSSL_ATOMIC_STORE(pkey->compositeOID, (i == 3) ? oid + 1 : oid);
        ExpectIntEQ(wolfSSL_i2d_PUBKEY(pkey, &out), WOLFSSL_FATAL_ERROR);
        ExpectNull(out);
    }
    if (pkey != NULL) {
        pkey->pkey.ptr = ptr;
        pkey->pkey_sz = sz;
        WOLFSSL_ATOMIC_STORE(pkey->compositeOID, oid);
    }
    return EXPECT_RESULT();
}

#ifndef NO_FILESYSTEM
/* A PKCS #8 key is refused under an EVP type its algorithm is not; under its
 * own type it decodes as that type or not at all. */
static int test_comp_ossl_pkcs8_type(const byte* p8, int p8Sz)
{
    EXPECT_DECLS;
    static const struct {
        int type;
        const char* file;   /* NULL for the composite key */
        int match;
    } rows[] = {
        { WC_EVP_PKEY_NONE, NULL, 0 },
        { WC_EVP_PKEY_RSA, NULL, 0 },
        { WC_EVP_PKEY_RSA, "./certs/server-keyPkcs8.der", 1 },
        { WC_EVP_PKEY_RSA, "./certs/rsapss/ca-rsapss-priv.der", 1 },
        { WC_EVP_PKEY_EC, NULL, 0 },
        { WC_EVP_PKEY_EC, "./certs/ecc-keyPkcs8.der", 1 },
        { WC_EVP_PKEY_DSA, NULL, 0 },
        { WC_EVP_PKEY_DH, NULL, 0 },
        { WC_EVP_PKEY_DH, "./certs/dh-priv-2048.der", 1 },
    #ifdef HAVE_ED25519
        { WC_EVP_PKEY_ED25519, NULL, 0 },
        { WC_EVP_PKEY_ED25519, "./certs/ed25519/server-ed25519-priv.der", 1 },
    #endif
    #ifdef HAVE_ED448
        { WC_EVP_PKEY_ED448, NULL, 0 },
        { WC_EVP_PKEY_ED448, "./certs/ed448/server-ed448-priv.der", 1 },
    #endif
        { WC_EVP_PKEY_DILITHIUM, NULL, 0 },
        { WC_EVP_PKEY_DILITHIUM, "./certs/mldsa/mldsa65-key.der", 1 },
        { WC_EVP_PKEY_DILITHIUM, "./certs/mldsa/mldsa87-key.der", 1 },
        { WC_EVP_PKEY_COMPOSITE, "./certs/mldsa/mldsa65-key.der", 0 }
    };
    WOLFSSL_EVP_PKEY* pkey = NULL;
    const unsigned char* p;
    byte* der = NULL;
    size_t derSz = 0;
    size_t i;

    for (i = 0; EXPECT_SUCCESS() && (i < sizeof(rows) / sizeof(*rows)); i++) {
        if (rows[i].file != NULL) {
            ExpectIntEQ(load_file(rows[i].file, &der, &derSz), 0);
            p = der;
        }
        else {
            p = p8;
            derSz = (size_t)p8Sz;
        }
        pkey = wolfSSL_d2i_PrivateKey(rows[i].type, NULL, &p, (long)derSz);
        if (!rows[i].match) {
            ExpectNull(pkey);
        }
        else if (pkey != NULL) {
            ExpectIntEQ(wolfSSL_EVP_PKEY_id(pkey), rows[i].type);
        }
        wolfSSL_EVP_PKEY_free(pkey);
        XFREE(der, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        der = NULL;
    }
    return EXPECT_RESULT();
}
#endif
#endif

/* A composite key round trips through the EVP_PKEY DER and PEM APIs, prints,
 * and every row has OBJ names. */
int test_wc_composite_ossl_pkey(void)
{
    EXPECT_DECLS;
#ifdef TEST_COMP_OSSL
    wc_CompositeKey* k = NULL;
    WOLFSSL_EVP_PKEY* pub = NULL;
    WOLFSSL_EVP_PKEY* priv = NULL;
    WOLFSSL_EVP_PKEY* pem = NULL;
#if defined(OPENSSL_ALL) && !defined(NO_PWDBASED)
    WOLFSSL_EVP_PKEY* pkcs8 = NULL;
#endif
    WOLFSSL_BIO* bio = NULL;
    WC_RNG rng;
    byte* spki = NULL;
    byte* p8 = NULL;
    unsigned char* out = NULL;
    const unsigned char* p;
    char* txt = NULL;
    char* str = NULL;
    const char* ln = NULL;
    int txtSz = 0;
#if defined(OPENSSL_ALL) && !defined(NO_PWDBASED) && !defined(NO_AES) && \
    defined(HAVE_AES_CBC) && defined(WOLFSSL_AES_256)
    char* name = NULL;
    char* header = NULL;
    unsigned char* data = NULL;
    long len = 0;
#endif
    WOLFSSL_ASN1_OBJECT* obj = NULL;
    char oid[32];
    char txtOid[32];
    int spkiSz = 0;
    int p8Sz = 0;
    int nid;
    int type = WC_COMPOSITE_NONE;

    XMEMSET(&rng, 0, sizeof(rng));
    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectNotNull(spki = (byte*)XMALLOC(TEST_COMP_BUF_SZ, NULL,
        DYNAMIC_TYPE_TMP_BUFFER));
    ExpectNotNull(p8 = (byte*)XMALLOC(TEST_COMP_BUF_SZ, NULL,
        DYNAMIC_TYPE_TMP_BUFFER));
    ExpectIntEQ(test_comp_ossl_key(0, &k, &type, &rng, spki, &spkiSz, p8,
        &p8Sz), TEST_SUCCESS);

    /* The SPKI decodes typed by its OID and encodes back unchanged. */
    p = spki;
    ExpectNotNull(pub = wolfSSL_d2i_PUBKEY(NULL, &p, spkiSz));
    ExpectIntEQ(wolfSSL_EVP_PKEY_id(pub), WC_EVP_PKEY_COMPOSITE);
    ExpectIntEQ(wolfSSL_i2d_PUBKEY(pub, &out), spkiSz);
    ExpectBufEQ(out, spki, spkiSz);
    XFREE(out, NULL, DYNAMIC_TYPE_OPENSSL);
    out = NULL;

    /* PKCS #8 decodes and encodes back unchanged; an SPKI does not. */
    p = spki;
    ExpectNull(wolfSSL_d2i_PrivateKey(WC_EVP_PKEY_COMPOSITE, NULL, &p,
        spkiSz));
    p = p8;
    ExpectNotNull(priv = wolfSSL_d2i_PrivateKey(WC_EVP_PKEY_COMPOSITE, NULL,
        &p, p8Sz));
    ExpectIntEQ(wolfSSL_i2d_PrivateKey(priv, &out), p8Sz);
    ExpectBufEQ(out, p8, p8Sz);
    XFREE(out, NULL, DYNAMIC_TYPE_OPENSSL);
    out = NULL;
    /* The private key encodes its public half, and NULL asks for the size. */
    ExpectIntEQ(wolfSSL_i2d_PUBKEY(priv, &out), spkiSz);
    ExpectBufEQ(out, spki, spkiSz);
    XFREE(out, NULL, DYNAMIC_TYPE_OPENSSL);
    out = NULL;
    ExpectIntEQ(wolfSSL_i2d_PUBKEY(pub, NULL), spkiSz);
    ExpectIntEQ(test_comp_ossl_bad_pkey(pub), TEST_SUCCESS);
#ifndef NO_FILESYSTEM
    ExpectIntEQ(test_comp_ossl_pkcs8_type(p8, p8Sz), TEST_SUCCESS);
#endif

    /* Both keys survive PEM. */
    ExpectNotNull(bio = wolfSSL_BIO_new(wolfSSL_BIO_s_mem()));
    ExpectIntEQ(wolfSSL_PEM_write_bio_PUBKEY(bio, pub), WOLFSSL_SUCCESS);
    ExpectNotNull(pem = wolfSSL_PEM_read_bio_PUBKEY(bio, NULL, NULL, NULL));
    ExpectIntEQ(wolfSSL_EVP_PKEY_id(pem), WC_EVP_PKEY_COMPOSITE);
    ExpectIntEQ(wolfSSL_i2d_PUBKEY(pem, &out), spkiSz);
    ExpectBufEQ(out, spki, spkiSz);
    XFREE(out, NULL, DYNAMIC_TYPE_OPENSSL);
    out = NULL;
    wolfSSL_EVP_PKEY_free(pem);
    pem = NULL;
#if defined(OPENSSL_ALL) && !defined(NO_PWDBASED)
    ExpectIntGT(wolfSSL_PEM_write_bio_PKCS8PrivateKey(bio, priv, NULL, NULL, 0,
        NULL, NULL), 0);
    ExpectNotNull(pem = wolfSSL_PEM_read_bio_PrivateKey(bio, NULL, NULL,
        NULL));
    ExpectIntEQ(wolfSSL_EVP_PKEY_id(pem), WC_EVP_PKEY_COMPOSITE);
    ExpectIntEQ(wolfSSL_i2d_PrivateKey(pem, &out), p8Sz);
    ExpectBufEQ(out, p8, p8Sz);
    XFREE(out, NULL, DYNAMIC_TYPE_OPENSSL);
    out = NULL;
    wolfSSL_EVP_PKEY_free(pem);
    pem = NULL;
#if !defined(NO_AES) && defined(HAVE_AES_CBC) && defined(WOLFSSL_AES_256)
    ExpectIntGT(wolfSSL_PEM_write_bio_PKCS8PrivateKey(bio, priv,
        wolfSSL_EVP_aes_256_cbc(), (char*)"yassl123", 8, NULL, NULL), 0);
    ExpectNotNull(pem = wolfSSL_PEM_read_bio_PrivateKey(bio, NULL, NULL,
        (void*)"yassl123"));
    ExpectIntEQ(wolfSSL_i2d_PrivateKey(pem, &out), p8Sz);
    ExpectBufEQ(out, p8, p8Sz);
    XFREE(out, NULL, DYNAMIC_TYPE_OPENSSL);
    out = NULL;
    wolfSSL_EVP_PKEY_free(pem);
    pem = NULL;
    /* The same encrypted key as DER, typed from its algorithm OID. */
    ExpectIntGT(wolfSSL_PEM_write_bio_PKCS8PrivateKey(bio, priv,
        wolfSSL_EVP_aes_256_cbc(), (char*)"yassl123", 8, NULL, NULL), 0);
    ExpectIntEQ(wolfSSL_PEM_read_bio(bio, &name, &header, &data, &len), 1);
    ExpectIntEQ(wolfSSL_BIO_write(bio, data, (int)len), (int)len);
    ExpectNotNull(pem = wolfSSL_d2i_PKCS8PrivateKey_bio(bio, NULL, NULL,
        (void*)"yassl123"));
    ExpectIntEQ(wolfSSL_i2d_PrivateKey(pem, &out), p8Sz);
    ExpectBufEQ(out, p8, p8Sz);
    XFREE(out, NULL, DYNAMIC_TYPE_OPENSSL);
    out = NULL;
    wolfSSL_EVP_PKEY_free(pem);
    pem = NULL;
    XFREE(name, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(header, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(data, NULL, DYNAMIC_TYPE_TMP_BUFFER);
#endif

    /* The unencrypted PKCS #8 readers type the key from its OID too. */
    p = p8;
    ExpectNotNull(pem = wolfSSL_d2i_PKCS8_PKEY(NULL, &p, p8Sz));
    ExpectNotNull(pkcs8 = wolfSSL_EVP_PKCS82PKEY(pem));
    ExpectIntEQ(wolfSSL_EVP_PKEY_id(pkcs8), WC_EVP_PKEY_COMPOSITE);
    wolfSSL_EVP_PKEY_free(pkcs8);
    pkcs8 = NULL;
    wolfSSL_EVP_PKEY_free(pem);
    pem = NULL;
    p = p8;
    ExpectNotNull(pem = wolfSSL_d2i_PrivateKey_EVP(NULL, (unsigned char**)&p,
        p8Sz));
    ExpectIntEQ(wolfSSL_EVP_PKEY_id(pem), WC_EVP_PKEY_COMPOSITE);
#endif

    /* The printed key names its row. */
    ExpectIntEQ(wolfSSL_EVP_PKEY_print_public(bio, pub, 0, NULL),
        WOLFSSL_SUCCESS);
    ExpectIntGT(txtSz = wolfSSL_BIO_get_mem_data(bio, &txt), 0);
    ExpectNotNull(str = (char*)XMALLOC((size_t)txtSz + 1, NULL,
        DYNAMIC_TYPE_TMP_BUFFER));
    if (EXPECT_SUCCESS()) {
        XMEMCPY(str, txt, (size_t)txtSz);
        str[txtSz] = '\0';
    }
    ExpectNotNull(ln = wolfSSL_OBJ_nid2ln(WC_NID_composite_base + type));
    ExpectNotNull(XSTRSTR(str, ln));
    XFREE(str, NULL, DYNAMIC_TYPE_TMP_BUFFER);

    for (type = wc_CompositeTypeNext(WC_COMPOSITE_NONE);
            type != WC_COMPOSITE_NONE; type = wc_CompositeTypeNext(type)) {
        nid = WC_NID_composite_base + type;
        ExpectIntEQ(wolfSSL_OBJ_sn2nid(wolfSSL_OBJ_nid2sn(nid)), nid);
        ExpectIntEQ(wolfSSL_OBJ_ln2nid(wolfSSL_OBJ_nid2ln(nid)), nid);
        ExpectNotNull(obj = wolfSSL_OBJ_nid2obj(nid));
        ExpectIntEQ(wolfSSL_OBJ_obj2nid(obj), nid);
        /* The type numbers follow the id-alg arcs, 36 below them. */
        (void)XSNPRINTF(oid, sizeof(oid), "1.3.6.1.5.5.7.6.%d", 36 + type);
        ExpectIntGT(wolfSSL_OBJ_obj2txt(txtOid, (int)sizeof(txtOid), obj, 1),
            0);
        ExpectStrEQ(txtOid, oid);
        wolfSSL_ASN1_OBJECT_free(obj);
        obj = NULL;
    }

    wolfSSL_BIO_free(bio);
    wolfSSL_EVP_PKEY_free(pem);
    wolfSSL_EVP_PKEY_free(priv);
    wolfSSL_EVP_PKEY_free(pub);
    test_comp_delete(k);
    XFREE(p8, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(spki, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    wc_FreeRng(&rng);
#endif
    return EXPECT_RESULT();
}

/* A composite root verifies through the X509 APIs, re-signs after its key is
 * set again, and a CSR signs and verifies. */
int test_wc_composite_ossl_x509(void)
{
    EXPECT_DECLS;
#if defined(TEST_COMP_OSSL) && defined(WOLFSSL_CERT_REQ)
    wc_CompositeKey* k = NULL;
    WOLFSSL_EVP_PKEY* pub = NULL;
    WOLFSSL_EVP_PKEY* priv = NULL;
    WOLFSSL_X509* x509 = NULL;
    WOLFSSL_X509* req = NULL;
    WOLFSSL_BIO* bio = NULL;
#ifdef WOLFSSL_DUAL_ALG_CERTS
    DecodedCert dc;
#endif
    WC_RNG rng;
    byte* spki = NULL;
    byte* p8 = NULL;
    byte* ca = NULL;
    unsigned char* out = NULL;
    const unsigned char* p;
    int spkiSz = 0;
    int p8Sz = 0;
    int caSz = 0;
    int outSz = 0;
    int pkeySz = 0;
    int type = WC_COMPOSITE_NONE;

    XMEMSET(&rng, 0, sizeof(rng));
    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectNotNull(spki = (byte*)XMALLOC(TEST_COMP_BUF_SZ, NULL,
        DYNAMIC_TYPE_TMP_BUFFER));
    ExpectNotNull(p8 = (byte*)XMALLOC(TEST_COMP_BUF_SZ, NULL,
        DYNAMIC_TYPE_TMP_BUFFER));
    ExpectNotNull(ca = (byte*)XMALLOC(TEST_COMP_CERT_SZ, NULL,
        DYNAMIC_TYPE_TMP_BUFFER));
    ExpectIntEQ(test_comp_ossl_key(1, &k, &type, &rng, spki, &spkiSz, p8,
        &p8Sz), TEST_SUCCESS);
    ExpectIntGT(caSz = test_comp_issue(ca, "ossl root", 1, COMPOSITE_TYPE, k,
        NULL, 0, COMPOSITE_TYPE, k, (int)wc_CompositeTypeToOid(type), &rng),
        0);
    p = p8;
    ExpectNotNull(priv = wolfSSL_d2i_PrivateKey(WC_EVP_PKEY_COMPOSITE, NULL,
        &p, p8Sz));

    p = ca;
    ExpectNotNull(x509 = wolfSSL_d2i_X509(NULL, &p, caSz));
    ExpectIntEQ(wolfSSL_X509_get_signature_nid(x509),
        WC_NID_composite_base + type);
    ExpectNotNull(pub = wolfSSL_X509_get_pubkey(x509));
    ExpectIntEQ(wolfSSL_EVP_PKEY_id(pub), WC_EVP_PKEY_COMPOSITE);
    ExpectIntEQ(wolfSSL_X509_verify(x509, pub), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_X509_verify(x509, priv), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_X509_check_private_key(x509, priv), WOLFSSL_SUCCESS);
    ExpectIntLE(wolfSSL_X509_sign(x509, pub, NULL), 0);
    /* Without a cert or a key nothing signs or verifies. */
    ExpectIntLE(wolfSSL_X509_sign(x509, NULL, NULL), 0);
    ExpectIntLE(wolfSSL_X509_sign(NULL, priv, NULL), 0);
    ExpectIntNE(wolfSSL_X509_verify(x509, NULL), WOLFSSL_SUCCESS);
    ExpectIntNE(wolfSSL_X509_verify(NULL, pub), WOLFSSL_SUCCESS);
    /* Nor does a private key whose stored key is empty. */
    if (priv != NULL) {
        pkeySz = priv->pkey_sz;
        priv->pkey_sz = 0;
    }
    ExpectIntLE(wolfSSL_X509_sign(x509, priv, NULL), 0);
    if (priv != NULL) {
        priv->pkey_sz = pkeySz;
    }
#ifdef WOLFSSL_DUAL_ALG_CERTS
    /* A composite key cannot take part in a dual-algorithm certificate. */
    wc_InitDecodedCert(&dc, ca, (word32)caSz, NULL);
    ExpectIntEQ(wc_ParseCert(&dc, CERT_TYPE, NO_VERIFY, NULL), 0);
    ExpectNotNull(out = (unsigned char*)XMALLOC(TEST_COMP_CERT_SZ, NULL,
        DYNAMIC_TYPE_TMP_BUFFER));
    ExpectIntEQ(wc_GeneratePreTBS(&dc, out, TEST_COMP_CERT_SZ),
        WC_NO_ERR_TRACE(NOT_COMPILED_IN));
    XFREE(out, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    out = NULL;
    wc_FreeDecodedCert(&dc);
#endif

    /* The re-signed root still verifies in wolfCrypt. */
    ExpectIntEQ(wolfSSL_X509_set_pubkey(x509, priv), WOLFSSL_SUCCESS);
    ExpectIntGT(wolfSSL_X509_sign(x509, priv, NULL), 0);
    ExpectIntGT(outSz = wolfSSL_i2d_X509(x509, &out), 0);
    ExpectIntEQ(test_comp_cm_verify(out, (word32)outSz, out, (word32)outSz),
        WOLFSSL_SUCCESS);
    XFREE(out, NULL, DYNAMIC_TYPE_OPENSSL);
    out = NULL;
    ExpectNotNull(bio = wolfSSL_BIO_new(wolfSSL_BIO_s_mem()));
    ExpectIntEQ(wolfSSL_i2d_X509_bio(bio, x509), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_BIO_ctrl_pending(bio), outSz);

    ExpectNotNull(req = wolfSSL_X509_REQ_new());
    ExpectIntEQ(wolfSSL_X509_REQ_set_pubkey(req, pub), WOLFSSL_SUCCESS);
    ExpectIntNE(wolfSSL_X509_REQ_sign(req, pub, NULL), WOLFSSL_SUCCESS);
    ExpectIntNE(wolfSSL_X509_REQ_sign(req, NULL, NULL), WOLFSSL_SUCCESS);
    ExpectIntNE(wolfSSL_X509_REQ_sign(NULL, priv, NULL), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_X509_REQ_sign(req, priv, NULL), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_X509_REQ_verify(req, pub), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_i2d_X509_REQ_bio(bio, req), WOLFSSL_SUCCESS);

    wolfSSL_BIO_free(bio);
    wolfSSL_X509_REQ_free(req);
    wolfSSL_X509_free(x509);
    wolfSSL_EVP_PKEY_free(priv);
    wolfSSL_EVP_PKEY_free(pub);
    test_comp_delete(k);
    XFREE(ca, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(p8, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(spki, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    wc_FreeRng(&rng);
#endif
    return EXPECT_RESULT();
}
