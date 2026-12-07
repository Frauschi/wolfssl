/* wc_composite.c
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

#include <wolfssl/wolfcrypt/libwolfssl_sources.h>

#ifdef WOLFSSL_HAVE_COMPOSITE_SIG

#include <wolfssl/wolfcrypt/wc_composite.h>
#include <wolfssl/wolfcrypt/asn.h>
#include <wolfssl/wolfcrypt/error-crypt.h>
#ifdef WOLF_CRYPTO_CB
    #include <wolfssl/wolfcrypt/cryptocb.h>
#endif
#ifdef NO_INLINE
    #include <wolfssl/wolfcrypt/misc.h>
#else
    #define WOLFSSL_MISC_INCLUDED
    #include <wolfcrypt/src/misc.c>
#endif

#define COMP_PREFIX_SZ          32
#define COMP_LABEL_TAG_SZ       8   /* "COMPSIG-" */
#define COMP_LABEL_MAX_SZ       48
#define COMP_PH_MAX_SZ          64
#define COMP_OID_SZ             8   /* 1.3.6.1.5.5.7.6.<arc> */
#define COMP_MPRIME_MAX_SZ      (COMP_PREFIX_SZ + COMP_LABEL_MAX_SZ + 1 + \
                                 WC_COMPOSITE_MAX_CTX_SZ + COMP_PH_MAX_SZ)
wc_static_assert(COMP_MPRIME_MAX_SZ <= WC_COMPOSITE_MPRIME_MAX_SZ);

#define COMP_MLDSA_KEY(slot)    (&((wc_CompositeMlDsa*)(slot))->key)
#define COMP_MLDSA_SEED(slot)   (((wc_CompositeMlDsa*)(slot))->seed)

typedef struct wc_CompSigOps wc_CompSigOps;

/* One component algorithm of a composite. */
typedef struct wc_CompSigComp {
    const wc_CompSigOps* ops;
    byte   algo;    /* enum wc_CompositeAlgo */
    int    param;   /* ML-DSA level, ECC curve id or RSA modulus bits */
    word16 pubSz;   /* 0 when variable */
    word16 privSz;  /* 0 when variable */
    word16 sigSz;   /* exact, or the maximum when variable */
    word16 keySz;   /* as wc_CompositeInfo firstKeySz and secondKeySz */
    byte   hash;    /* hash of M' for a traditional signature */
    byte   mgf;     /* MGF1 for RSA-PSS, 0 for PKCS #1 v1.5 */
} wc_CompSigComp;

/* With out NULL, export sets *outSz to the size it needs. */
struct wc_CompSigOps {
    int  (*init)(void* slot, const wc_CompSigComp* c, void* heap,
        int devId);
    void (*free)(void* slot);
    int  (*importPub)(void* slot, const wc_CompSigComp* c,
        const byte* in, word32 inSz);
    int  (*exportPub)(void* slot, const wc_CompSigComp* c,
        byte* out, word32* outSz);
    /* A second public key encoding importPub accepts, or NULL. exportAltPub
     * is NULL when the build cannot write that encoding. */
    int  (*altPub)(const wc_CompSigComp* c, const byte* in, word32 inSz);
    int  (*exportAltPub)(void* slot, byte* out, word32* outSz);
#ifdef WC_COMPOSITE_SIGN
    int  (*makeKey)(void* slot, const wc_CompSigComp* c, WC_RNG* rng);
    int  (*importPriv)(void* slot, const wc_CompSigComp* c,
        const byte* in, word32 inSz);
    int  (*exportPriv)(void* slot, const wc_CompSigComp* c,
        byte* out, word32* outSz);
    int  (*check)(void* slot, const wc_CompSigComp* c);
    int  (*sign)(void* slot, const wc_CompSigComp* c,
        const byte* label, byte labelSz, const byte* m, word32 mSz,
        byte* sig, word32* sigSz, WC_RNG* rng, wc_CompositeScratch* s);
#endif
#ifdef WC_COMPOSITE_VERIFY
    int  (*verify)(void* slot, const wc_CompSigComp* c,
        const byte* label, byte labelSz, const byte* m, word32 mSz,
        const byte* sig, word32 sigSz, int* res, wc_CompositeScratch* s);
#endif
};

struct wc_CompositeParams {
    const char*    prefix;
    const char*    label;
    byte           labelSz;
    wc_CompSigComp first;
    wc_CompSigComp second;
    int            type;
    byte           phType;
    word32         oidSum;
    byte           oid[COMP_OID_SZ];
    word16         tlsScheme;
    byte           tlsCertOnly;
};

#ifdef WC_COMPOSITE_SIGN
    #define COMP_SIGN_OPS(mk, ip, ep, ck, sg)   mk, ip, ep, ck, sg,
#else
    #define COMP_SIGN_OPS(mk, ip, ep, ck, sg) /* null expansion */
#endif
#ifdef WC_COMPOSITE_VERIFY
    #define COMP_VERIFY_OPS(vf)                 vf
#else
    #define COMP_VERIFY_OPS(vf) /* null expansion */
#endif

#if defined(WOLFSSL_ASYNC_CRYPT) && defined(WC_COMPOSITE_SIGN)
/* Wait for a device to finish a pending op. A crypto callback finishes one
 * when the request is repeated, so WC_PENDING_E is left to the caller. */
static int compAsyncWait(int ret, WC_ASYNC_DEV* dev, word32 flags)
{
#if defined(WOLFSSL_ASYNC_CRYPT_SW) || defined(HAVE_INTEL_QA) || \
    defined(HAVE_CAVIUM)
    ret = wc_AsyncWait(ret, dev, flags);
#else
    (void)dev;
    (void)flags;
#endif
    return ret;
}
#endif

/* *outSz is the size of out on entry and the digest size on return. */
static int compHash(int hashType, const byte* m, word32 mSz, byte* out,
    word32* outSz, void* heap, int devId)
{
    word32 bufSz = *outSz;
    int ret = wc_HashGetDigestSize((enum wc_HashType)hashType);

    if (ret > 0) {
        *outSz = (word32)ret;
        if (bufSz < *outSz) {
            ret = BUFFER_E;
        }
        else {
            ret = wc_Hash_ex((enum wc_HashType)hashType, m, mSz, out, *outSz,
                heap, devId);
        }
    }
    return ret;
}

#if defined(WC_COMPOSITE_USE_RSA) || \
    (defined(WC_COMPOSITE_USE_ECC) && defined(WC_COMPOSITE_SIGN))
/* Match the tags of the first two fields, rejecting a PKCS #8 or
 * SubjectPublicKeyInfo wrapper around a component key. */
static int compCheckDer(const byte* in, word32 inSz, byte tag1, byte tag2)
{
    word32 idx = 0;
    int len = 0;
    byte tag = 0;
    int ret = GetSequence(in, &idx, &len, inSz);

    if (ret >= 0) {
        ret = GetASNTag(in, &idx, &tag, inSz);
    }
    if ((ret == 0) && (tag == tag1)) {
        ret = GetLength(in, &idx, &len, inSz);
    }
    else if (ret == 0) {
        ret = ASN_PARSE_E;
    }
    if (ret >= 0) {
        idx += (word32)len;
        ret = GetASNTag(in, &idx, &tag, inSz);
    }
    if ((ret == 0) && (tag != tag2)) {
        ret = ASN_PARSE_E;
    }
    return (ret < 0) ? ret : 0;
}
#endif

/* ML-DSA. The private key is the 32-byte seed, kept next to the key. */

static int compMlDsaInit(void* slot, const wc_CompSigComp* c, void* heap,
    int devId)
{
    int ret = wc_MlDsaKey_Init(COMP_MLDSA_KEY(slot), heap, devId);

    if (ret == 0) {
        ret = wc_MlDsaKey_SetParams(COMP_MLDSA_KEY(slot), (byte)c->param);
        if (ret != 0) {
            wc_MlDsaKey_Free(COMP_MLDSA_KEY(slot));
        }
    }
    return ret;
}

static void compMlDsaFree(void* slot)
{
    wc_MlDsaKey_Free(COMP_MLDSA_KEY(slot));
    ForceZero(COMP_MLDSA_SEED(slot), MLDSA_SEED_SZ);
}

static int compMlDsaImportPub(void* slot, const wc_CompSigComp* c,
    const byte* in, word32 inSz)
{
    (void)c;
    return wc_MlDsaKey_ImportPubRaw(COMP_MLDSA_KEY(slot), in, inSz);
}

static int compMlDsaExportPub(void* slot, const wc_CompSigComp* c,
    byte* out, word32* outSz)
{
    int ret = 0;

    if (out == NULL) {
        *outSz = c->pubSz;
    }
    else {
        ret = wc_MlDsaKey_ExportPubRaw(COMP_MLDSA_KEY(slot), out, outSz);
    }
    return ret;
}

#ifdef WC_COMPOSITE_SIGN
static int compMlDsaMakeKey(void* slot, const wc_CompSigComp* c,
    WC_RNG* rng)
{
    int ret = wc_RNG_GenerateBlock(rng, COMP_MLDSA_SEED(slot), c->privSz);

    if (ret == 0) {
        ret = wc_MlDsaKey_MakeKeyFromSeed(COMP_MLDSA_KEY(slot),
            COMP_MLDSA_SEED(slot));
    }
    return ret;
}

static int compMlDsaImportPriv(void* slot, const wc_CompSigComp* c,
    const byte* in, word32 inSz)
{
    (void)c;
    XMEMCPY(COMP_MLDSA_SEED(slot), in, inSz);
    return wc_MlDsaKey_MakeKeyFromSeed(COMP_MLDSA_KEY(slot),
        COMP_MLDSA_SEED(slot));
}

static int compMlDsaExportPriv(void* slot, const wc_CompSigComp* c,
    byte* out, word32* outSz)
{
    if (out != NULL) {
        XMEMCPY(out, COMP_MLDSA_SEED(slot), c->privSz);
    }
    *outSz = c->privSz;
    return 0;
}

static int compMlDsaCheck(void* slot, const wc_CompSigComp* c)
{
    (void)c;
#ifdef WOLFSSL_MLDSA_CHECK_KEY
    return wc_MlDsaKey_CheckKey(COMP_MLDSA_KEY(slot));
#else
    (void)slot;
    return NOT_COMPILED_IN;
#endif
}

static int compMlDsaSign(void* slot, const wc_CompSigComp* c,
    const byte* label, byte labelSz, const byte* m, word32 mSz, byte* sig,
    word32* sigSz, WC_RNG* rng, wc_CompositeScratch* s)
{
    (void)c;
    (void)s;
    return wc_MlDsaKey_SignCtx(COMP_MLDSA_KEY(slot), label, labelSz, sig, sigSz,
        m, mSz, rng);
}
#endif /* WC_COMPOSITE_SIGN */

#ifdef WC_COMPOSITE_VERIFY
static int compMlDsaVerify(void* slot, const wc_CompSigComp* c,
    const byte* label, byte labelSz, const byte* m, word32 mSz,
    const byte* sig, word32 sigSz, int* res, wc_CompositeScratch* s)
{
    (void)c;
    (void)s;
    return wc_MlDsaKey_VerifyCtx(COMP_MLDSA_KEY(slot), sig, sigSz, label,
        labelSz, m, mSz, res);
}
#endif

static const wc_CompSigOps compMlDsaOps = {
    compMlDsaInit, compMlDsaFree, compMlDsaImportPub, compMlDsaExportPub,
    NULL, NULL,
    COMP_SIGN_OPS(compMlDsaMakeKey, compMlDsaImportPriv, compMlDsaExportPriv,
        compMlDsaCheck, compMlDsaSign)
    COMP_VERIFY_OPS(compMlDsaVerify)
};

#ifdef WC_COMPOSITE_USE_ECC
/* ECDSA. Public key is an ECPoint, private key an ECPrivateKey. */

static int compEccInit(void* slot, const wc_CompSigComp* c, void* heap,
    int devId)
{
    (void)c;
    return wc_ecc_init_ex((ecc_key*)slot, heap, devId);
}

static void compEccFree(void* slot)
{
    (void)wc_ecc_free((ecc_key*)slot);
}

/* RFC 10073 also allows a compressed point; the ECC layer decides support. */
static int compEccCompressed(const wc_CompSigComp* c, const byte* in,
    word32 inSz)
{
    return ((in[0] == ECC_POINT_COMP_EVEN) || (in[0] == ECC_POINT_COMP_ODD)) &&
        (inSz == (word32)c->keySz + 1);
}

static int compEccImportPub(void* slot, const wc_CompSigComp* c,
    const byte* in, word32 inSz)
{
    int ret = 0;

    if ((in[0] != ECC_POINT_UNCOMP) && !compEccCompressed(c, in, inSz)) {
        ret = ECC_BAD_ARG_E;
    }
    if (ret == 0) {
        ret = wc_ecc_import_x963_ex(in, inSz, (ecc_key*)slot, c->param);
    }
    return ret;
}

static int compEccExportPub(void* slot, const wc_CompSigComp* c,
    byte* out, word32* outSz)
{
    int ret = 0;

    if (out == NULL) {
        *outSz = c->pubSz;
    }
    else {
        ret = wc_ecc_export_x963((ecc_key*)slot, out, outSz);
    }
    return ret;
}

#ifdef HAVE_COMP_KEY
static int compEccExportCompressed(void* slot, byte* out, word32* outSz)
{
    return wc_ecc_export_x963_ex((ecc_key*)slot, out, outSz, 1);
}
#endif

#ifdef WC_COMPOSITE_SIGN
static int compEccMakeKey(void* slot, const wc_CompSigComp* c,
    WC_RNG* rng)
{
    int ret = wc_ecc_get_curve_size_from_id(c->param);

    if (ret > 0) {
        int sz = ret;

        do {
            ret = wc_ecc_make_key_ex(rng, sz, (ecc_key*)slot, c->param);
        #ifdef WOLFSSL_ASYNC_CRYPT
            ret = compAsyncWait(ret, &((ecc_key*)slot)->asyncDev,
                WC_ASYNC_FLAG_NONE);
        #endif
        } while (ret == WC_NO_ERR_TRACE(WC_PENDING_E));
    }
    return ret;
}

static int compEccImportPriv(void* slot, const wc_CompSigComp* c,
    const byte* in, word32 inSz)
{
    word32 idx = 0;
    WC_RNG* rng = NULL;
#if defined(ECC_TIMING_RESISTANT) && !defined(WC_NO_RNG)
    WC_RNG localRng;
    int rngInit = 0;
#endif
    int ret = compCheckDer(in, inSz, ASN_INTEGER, ASN_OCTET_STRING);

    if (ret == 0) {
        ret = wc_EccPrivateKeyDecode(in, &idx, (ecc_key*)slot, inSz);
    }
    if ((ret == 0) && (idx != inSz)) {
        ret = ASN_PARSE_E;
    }
    if ((ret == 0) && ((((ecc_key*)slot)->dp == NULL) ||
            (((ecc_key*)slot)->dp->id != c->param))) {
        ret = ECC_CURVE_OID_E;
    }
#if defined(ECC_TIMING_RESISTANT) && !defined(WC_NO_RNG)
    /* Blinds the public point derivation in builds without SP ECC. */
    if (ret == 0) {
        ret = wc_InitRng_ex(&localRng, ((ecc_key*)slot)->heap,
            INVALID_DEVID);
    }
    if (ret == 0) {
        rngInit = 1;
        rng = &localRng;
    }
#endif
    if (ret == 0) {
        ret = wc_ecc_make_pub_ex((ecc_key*)slot, NULL, rng);
    }
#if defined(ECC_TIMING_RESISTANT) && !defined(WC_NO_RNG)
    if (rngInit) {
        wc_FreeRng(&localRng);
    }
#endif
    return ret;
}

static int compEccExportPriv(void* slot, const wc_CompSigComp* c,
    byte* out, word32* outSz)
{
    int ret = wc_EccPrivateKeyToDer((ecc_key*)slot, out,
        (out == NULL) ? 0 : *outSz);

    (void)c;
    if (ret > 0) {
        *outSz = (word32)ret;
        ret = 0;
    }
    return ret;
}

static int compEccCheck(void* slot, const wc_CompSigComp* c)
{
    (void)c;
    return wc_ecc_check_key((ecc_key*)slot);
}

static int compEccSign(void* slot, const wc_CompSigComp* c,
    const byte* label, byte labelSz, const byte* m, word32 mSz, byte* sig,
    word32* sigSz, WC_RNG* rng, wc_CompositeScratch* s)
{
    word32 digestSz = sizeof(s->digest);
    int ret = compHash(c->hash, m, mSz, s->digest, &digestSz, NULL,
        s->hashDevId);

    (void)label;
    (void)labelSz;
    if (ret == 0) {
        ret = wc_ecc_sign_hash(s->digest, digestSz, sig, sigSz, rng,
            (ecc_key*)slot);
    }
    return ret;
}
#endif /* WC_COMPOSITE_SIGN */

#ifdef WC_COMPOSITE_VERIFY
static int compEccVerify(void* slot, const wc_CompSigComp* c,
    const byte* label, byte labelSz, const byte* m, word32 mSz,
    const byte* sig, word32 sigSz, int* res, wc_CompositeScratch* s)
{
    word32 digestSz = sizeof(s->digest);
    int ret = compHash(c->hash, m, mSz, s->digest, &digestSz, NULL,
        s->hashDevId);

    (void)label;
    (void)labelSz;
    if (ret == 0) {
        ret = wc_ecc_verify_hash(sig, sigSz, s->digest, digestSz, res,
            (ecc_key*)slot);
    }
    return ret;
}
#endif

static const wc_CompSigOps compEccOps = {
    compEccInit, compEccFree, compEccImportPub, compEccExportPub,
#ifdef HAVE_COMP_KEY
    compEccCompressed, compEccExportCompressed,
#else
    compEccCompressed, NULL,
#endif
    COMP_SIGN_OPS(compEccMakeKey, compEccImportPriv, compEccExportPriv,
        compEccCheck, compEccSign)
    COMP_VERIFY_OPS(compEccVerify)
};
#endif /* WC_COMPOSITE_USE_ECC */

#ifdef WC_COMPOSITE_USE_RSA
/* RSA. Public key is an RSAPublicKey, private key an RSAPrivateKey. */

#if !defined(WOLFSSL_RSA_PUBLIC_ONLY) && !defined(WOLFSSL_RSA_VERIFY_ONLY)
    #define COMP_RSA_PRIVATE
#endif

static int compRsaInit(void* slot, const wc_CompSigComp* c, void* heap,
    int devId)
{
    (void)c;
    return wc_InitRsaKey_ex((RsaKey*)slot, heap, devId);
}

static void compRsaFree(void* slot)
{
    (void)wc_FreeRsaKey((RsaKey*)slot);
}

static int compRsaCheckSize(void* slot, const wc_CompSigComp* c)
{
    int ret = 0;

    if (mp_count_bits(&((RsaKey*)slot)->n) != c->param) {
        ret = WC_KEY_SIZE_E;
    }
    return ret;
}

static int compRsaImportPub(void* slot, const wc_CompSigComp* c,
    const byte* in, word32 inSz)
{
    word32 idx = 0;
    int ret = compCheckDer(in, inSz, ASN_INTEGER, ASN_INTEGER);

    if (ret == 0) {
        ret = wc_RsaPublicKeyDecode(in, &idx, (RsaKey*)slot, inSz);
    }
    if ((ret == 0) && (idx != inSz)) {
        ret = ASN_PARSE_E;
    }
    if (ret == 0) {
        ret = compRsaCheckSize(slot, c);
    }
    return ret;
}

static int compRsaExportPub(void* slot, const wc_CompSigComp* c,
    byte* out, word32* outSz)
{
    int ret;

    (void)c;
    if (out == NULL) {
        ret = wc_RsaPublicKeyDerSize((RsaKey*)slot, 0);
    }
    else {
        ret = wc_RsaKeyToPublicDer_ex((RsaKey*)slot, out, *outSz, 0);
    }
    if (ret > 0) {
        *outSz = (word32)ret;
        ret = 0;
    }
    return ret;
}

#ifdef WC_COMPOSITE_SIGN
static int compRsaMakeKey(void* slot, const wc_CompSigComp* c,
    WC_RNG* rng)
{
#if defined(WOLFSSL_KEY_GEN) && defined(COMP_RSA_PRIVATE)
    int ret;

    do {
        ret = wc_MakeRsaKey((RsaKey*)slot, c->param, WC_RSA_EXPONENT, rng);
    #ifdef WOLFSSL_ASYNC_CRYPT
        ret = compAsyncWait(ret, &((RsaKey*)slot)->asyncDev,
            WC_ASYNC_FLAG_NONE);
    #endif
    } while (ret == WC_NO_ERR_TRACE(WC_PENDING_E));
    return ret;
#else
    (void)slot;
    (void)c;
    (void)rng;
    return NOT_COMPILED_IN;
#endif
}

static int compRsaImportPriv(void* slot, const wc_CompSigComp* c,
    const byte* in, word32 inSz)
{
#ifdef COMP_RSA_PRIVATE
    word32 idx = 0;
    int ret = compCheckDer(in, inSz, ASN_INTEGER, ASN_INTEGER);

    if (ret == 0) {
        ret = wc_RsaPrivateKeyDecode(in, &idx, (RsaKey*)slot, inSz);
    }
    if ((ret == 0) && (idx != inSz)) {
        ret = ASN_PARSE_E;
    }
    if (ret == 0) {
        ret = compRsaCheckSize(slot, c);
    }
    return ret;
#else
    (void)slot;
    (void)c;
    (void)in;
    (void)inSz;
    return NOT_COMPILED_IN;
#endif
}

static int compRsaExportPriv(void* slot, const wc_CompSigComp* c,
    byte* out, word32* outSz)
{
#ifdef COMP_RSA_PRIVATE
    int ret = wc_RsaKeyToDer((RsaKey*)slot, out,
        (out == NULL) ? 0 : *outSz);

    (void)c;
    if (ret > 0) {
        *outSz = (word32)ret;
        ret = 0;
    }
    return ret;
#else
    (void)slot;
    (void)c;
    (void)out;
    (void)outSz;
    return NOT_COMPILED_IN;
#endif
}

static int compRsaCheck(void* slot, const wc_CompSigComp* c)
{
    (void)c;
#ifdef WOLFSSL_RSA_KEY_CHECK
    return wc_CheckRsaKey((RsaKey*)slot);
#else
    (void)slot;
    return 0;
#endif
}

static int compRsaSign(void* slot, const wc_CompSigComp* c,
    const byte* label, byte labelSz, const byte* m, word32 mSz, byte* sig,
    word32* sigSz, WC_RNG* rng, wc_CompositeScratch* s)
{
#ifdef COMP_RSA_PRIVATE
    byte* digest = s->digest;
    byte enc[MAX_DER_DIGEST_SZ];
    word32 digestSz = sizeof(s->digest);
    word32 encSz;
    int ret = compHash(c->hash, m, mSz, digest, &digestSz, NULL,
        s->hashDevId);

    (void)label;
    (void)labelSz;
    if ((ret == 0) && (c->mgf != 0)) {
    #ifdef WC_RSA_PSS
        ret = wc_RsaPSS_Sign_ex(digest, digestSz, sig, *sigSz,
            (enum wc_HashType)c->hash, c->mgf, (int)digestSz,
            (RsaKey*)slot, rng);
    #else
        ret = NOT_COMPILED_IN;
    #endif
    }
    else if (ret == 0) {
        encSz = wc_EncodeSignature(enc, digest, digestSz,
            wc_HashGetOID((enum wc_HashType)c->hash));
        if (encSz == 0) {
            ret = BAD_FUNC_ARG;
        }
        else {
            ret = wc_RsaSSL_Sign(enc, encSz, sig, *sigSz, (RsaKey*)slot,
                rng);
        }
    }
    if (ret > 0) {
        *sigSz = (word32)ret;
        ret = 0;
    }
    return ret;
#else
    (void)slot;
    (void)c;
    (void)label;
    (void)labelSz;
    (void)m;
    (void)mSz;
    (void)sig;
    (void)sigSz;
    (void)rng;
    (void)s;
    return NOT_COMPILED_IN;
#endif
}
#endif /* WC_COMPOSITE_SIGN */

#ifdef WC_COMPOSITE_VERIFY
static int compRsaVerify(void* slot, const wc_CompSigComp* c,
    const byte* label, byte labelSz, const byte* m, word32 mSz,
    const byte* sig, word32 sigSz, int* res, wc_CompositeScratch* s)
{
    byte* digest = s->digest;
    byte* buf = s->rsa;
    byte enc[MAX_DER_DIGEST_SZ];
    word32 digestSz = sizeof(s->digest);
    word32 encSz;
    byte* dec = NULL;
    int ret = 0;

    (void)label;
    (void)labelSz;
    if (sigSz != (word32)c->param / 8) {
        ret = BUFFER_E;
    }
    if (ret == 0) {
        ret = compHash(c->hash, m, mSz, digest, &digestSz, NULL,
            s->hashDevId);
    }
    if (ret == 0) {
        /* A resumed verify finds its result in buf. */
        if (!s->again) {
            XMEMCPY(buf, sig, sigSz);
        }
        if (c->mgf != 0) {
        #ifdef WC_RSA_PSS
            ret = wc_RsaPSS_VerifyCheckInline(buf, sigSz, &dec, digest,
                digestSz, (enum wc_HashType)c->hash, c->mgf,
                (RsaKey*)slot);
            if (ret > 0) {
                *res = 1;
                ret = 0;
            }
        #else
            ret = NOT_COMPILED_IN;
        #endif
        }
        else {
            ret = wc_RsaSSL_VerifyInline(buf, sigSz, &dec, (RsaKey*)slot);
            if (ret > 0) {
                encSz = wc_EncodeSignature(enc, digest, digestSz,
                    wc_HashGetOID((enum wc_HashType)c->hash));
                *res = ((word32)ret == encSz) && (encSz != 0) &&
                    (XMEMCMP(dec, enc, encSz) == 0);
                ret = 0;
            }
        }
    }
    return ret;
}
#endif /* WC_COMPOSITE_VERIFY */

static const wc_CompSigOps compRsaOps = {
    compRsaInit, compRsaFree, compRsaImportPub, compRsaExportPub, NULL, NULL,
    COMP_SIGN_OPS(compRsaMakeKey, compRsaImportPriv, compRsaExportPriv,
        compRsaCheck, compRsaSign)
    COMP_VERIFY_OPS(compRsaVerify)
};
#endif /* WC_COMPOSITE_USE_RSA */

#ifdef WC_COMPOSITE_USE_ED25519
/* Ed25519. Raw keys; signs M' as the message with no context. */

static int compEd25519Init(void* slot, const wc_CompSigComp* c, void* heap,
    int devId)
{
    (void)c;
    return wc_ed25519_init_ex((ed25519_key*)slot, heap, devId);
}

static void compEd25519Free(void* slot)
{
    wc_ed25519_free((ed25519_key*)slot);
}

static int compEd25519ImportPub(void* slot,
    const wc_CompSigComp* c, const byte* in, word32 inSz)
{
    (void)c;
    return wc_ed25519_import_public(in, inSz, (ed25519_key*)slot);
}

static int compEd25519ExportPub(void* slot,
    const wc_CompSigComp* c, byte* out, word32* outSz)
{
    int ret = 0;

    if (out == NULL) {
        *outSz = c->pubSz;
    }
    else {
        ret = wc_ed25519_export_public((ed25519_key*)slot, out, outSz);
    }
    return ret;
}

#ifdef WC_COMPOSITE_SIGN
static int compEd25519MakeKey(void* slot, const wc_CompSigComp* c,
    WC_RNG* rng)
{
    (void)c;
    return wc_ed25519_make_key(rng, ED25519_KEY_SIZE, (ed25519_key*)slot);
}

static int compEd25519ImportPriv(void* slot,
    const wc_CompSigComp* c, const byte* in, word32 inSz)
{
    byte pub[ED25519_PUB_KEY_SIZE];
    int ret = wc_ed25519_import_private_only(in, inSz, (ed25519_key*)slot);

    (void)c;
    if (ret == 0) {
        ret = wc_ed25519_make_public((ed25519_key*)slot, pub, sizeof(pub));
    }
    return ret;
}

static int compEd25519ExportPriv(void* slot,
    const wc_CompSigComp* c, byte* out, word32* outSz)
{
    int ret = 0;

    if (out == NULL) {
        *outSz = c->privSz;
    }
    else {
        ret = wc_ed25519_export_private_only((ed25519_key*)slot, out,
            outSz);
    }
    return ret;
}

static int compEd25519Check(void* slot, const wc_CompSigComp* c)
{
    (void)c;
    return wc_ed25519_check_key((ed25519_key*)slot);
}

static int compEd25519Sign(void* slot, const wc_CompSigComp* c,
    const byte* label, byte labelSz, const byte* m, word32 mSz, byte* sig,
    word32* sigSz, WC_RNG* rng, wc_CompositeScratch* s)
{
    (void)c;
    (void)label;
    (void)labelSz;
    (void)rng;
    (void)s;
    return wc_ed25519_sign_msg(m, mSz, sig, sigSz, (ed25519_key*)slot);
}
#endif /* WC_COMPOSITE_SIGN */

#ifdef WC_COMPOSITE_VERIFY
static int compEd25519Verify(void* slot, const wc_CompSigComp* c,
    const byte* label, byte labelSz, const byte* m, word32 mSz,
    const byte* sig, word32 sigSz, int* res, wc_CompositeScratch* s)
{
    (void)c;
    (void)label;
    (void)labelSz;
    (void)s;
    return wc_ed25519_verify_msg(sig, sigSz, m, mSz, res,
        (ed25519_key*)slot);
}
#endif

static const wc_CompSigOps compEd25519Ops = {
    compEd25519Init, compEd25519Free, compEd25519ImportPub,
    compEd25519ExportPub, NULL, NULL,
    COMP_SIGN_OPS(compEd25519MakeKey, compEd25519ImportPriv,
        compEd25519ExportPriv, compEd25519Check, compEd25519Sign)
    COMP_VERIFY_OPS(compEd25519Verify)
};
#endif /* WC_COMPOSITE_USE_ED25519 */

#ifdef WC_COMPOSITE_USE_ED448
/* Ed448. Raw keys; signs M' as the message with an empty context. */

static int compEd448Init(void* slot, const wc_CompSigComp* c, void* heap,
    int devId)
{
    (void)c;
    return wc_ed448_init_ex((ed448_key*)slot, heap, devId);
}

static void compEd448Free(void* slot)
{
    wc_ed448_free((ed448_key*)slot);
}

static int compEd448ImportPub(void* slot, const wc_CompSigComp* c,
    const byte* in, word32 inSz)
{
    (void)c;
    return wc_ed448_import_public(in, inSz, (ed448_key*)slot);
}

static int compEd448ExportPub(void* slot, const wc_CompSigComp* c,
    byte* out, word32* outSz)
{
    int ret = 0;

    if (out == NULL) {
        *outSz = c->pubSz;
    }
    else {
        ret = wc_ed448_export_public((ed448_key*)slot, out, outSz);
    }
    return ret;
}

#ifdef WC_COMPOSITE_SIGN
static int compEd448MakeKey(void* slot, const wc_CompSigComp* c,
    WC_RNG* rng)
{
    (void)c;
    return wc_ed448_make_key(rng, ED448_KEY_SIZE, (ed448_key*)slot);
}

static int compEd448ImportPriv(void* slot, const wc_CompSigComp* c,
    const byte* in, word32 inSz)
{
    byte pub[ED448_PUB_KEY_SIZE];
    int ret = wc_ed448_import_private_only(in, inSz, (ed448_key*)slot);

    (void)c;
    if (ret == 0) {
        ret = wc_ed448_make_public((ed448_key*)slot, pub, sizeof(pub));
    }
    return ret;
}

static int compEd448ExportPriv(void* slot, const wc_CompSigComp* c,
    byte* out, word32* outSz)
{
    int ret = 0;

    if (out == NULL) {
        *outSz = c->privSz;
    }
    else {
        ret = wc_ed448_export_private_only((ed448_key*)slot, out, outSz);
    }
    return ret;
}

static int compEd448Check(void* slot, const wc_CompSigComp* c)
{
    (void)c;
    return wc_ed448_check_key((ed448_key*)slot);
}

static int compEd448Sign(void* slot, const wc_CompSigComp* c,
    const byte* label, byte labelSz, const byte* m, word32 mSz, byte* sig,
    word32* sigSz, WC_RNG* rng, wc_CompositeScratch* s)
{
    (void)c;
    (void)label;
    (void)labelSz;
    (void)rng;
    (void)s;
    return wc_ed448_sign_msg(m, mSz, sig, sigSz, (ed448_key*)slot, NULL, 0);
}
#endif /* WC_COMPOSITE_SIGN */

#ifdef WC_COMPOSITE_VERIFY
static int compEd448Verify(void* slot, const wc_CompSigComp* c,
    const byte* label, byte labelSz, const byte* m, word32 mSz,
    const byte* sig, word32 sigSz, int* res, wc_CompositeScratch* s)
{
    (void)c;
    (void)label;
    (void)labelSz;
    (void)s;
    return wc_ed448_verify_msg(sig, sigSz, m, mSz, res, (ed448_key*)slot,
        NULL, 0);
}
#endif

static const wc_CompSigOps compEd448Ops = {
    compEd448Init, compEd448Free, compEd448ImportPub, compEd448ExportPub,
    NULL, NULL,
    COMP_SIGN_OPS(compEd448MakeKey, compEd448ImportPriv, compEd448ExportPriv,
        compEd448Check, compEd448Sign)
    COMP_VERIFY_OPS(compEd448Verify)
};
#endif /* WC_COMPOSITE_USE_ED448 */

#define COMP_MLDSA(level, pubSz, sigSz, keySz) \
    { &compMlDsaOps, WC_COMPOSITE_ALGO_MLDSA, level, pubSz, MLDSA_SEED_SZ, \
      sigSz, keySz, 0, 0 }
#define COMP_MLDSA44 \
    COMP_MLDSA(WC_ML_DSA_44, WC_MLDSA_44_PUB_KEY_SIZE, WC_MLDSA_44_SIG_SIZE, \
        WC_MLDSA_44_KEY_SIZE)
#define COMP_MLDSA65 \
    COMP_MLDSA(WC_ML_DSA_65, WC_MLDSA_65_PUB_KEY_SIZE, WC_MLDSA_65_SIG_SIZE, \
        WC_MLDSA_65_KEY_SIZE)
#define COMP_MLDSA87 \
    COMP_MLDSA(WC_ML_DSA_87, WC_MLDSA_87_PUB_KEY_SIZE, WC_MLDSA_87_SIG_SIZE, \
        WC_MLDSA_87_KEY_SIZE)
#define COMP_RSA_PSS(bits, hash, mgf) \
    { &compRsaOps, WC_COMPOSITE_ALGO_RSA_PSS, bits, 0, 0, (bits) / 8, \
      (bits) / 8, hash, mgf }
#define COMP_RSA_PKCS15(bits, hash) \
    { &compRsaOps, WC_COMPOSITE_ALGO_RSA_PKCS15, bits, 0, 0, (bits) / 8, \
      (bits) / 8, hash, 0 }
/* pubSz is an uncompressed point, so the curve size is (pubSz - 1) / 2. */
#define COMP_ECDSA(curve, pubSz, sigSz, hash) \
    { &compEccOps, WC_COMPOSITE_ALGO_ECDSA, curve, pubSz, 0, sigSz, \
      ((pubSz) - 1) / 2, hash, 0 }
#define COMP_ED25519 \
    { &compEd25519Ops, WC_COMPOSITE_ALGO_ED25519, 0, ED25519_PUB_KEY_SIZE, \
      ED25519_KEY_SIZE, ED25519_SIG_SIZE, ED25519_KEY_SIZE, 0, 0 }
#define COMP_ED448 \
    { &compEd448Ops, WC_COMPOSITE_ALGO_ED448, 0, ED448_PUB_KEY_SIZE, \
      ED448_KEY_SIZE, ED448_SIG_SIZE, ED448_KEY_SIZE, 0, 0 }

static const char compPrefix2025[] = "CompositeAlgorithmSignatures2025";

/* The size fails to compile for a label longer than COMP_LABEL_MAX_SZ. */
#define COMP_LABEL(s) \
    compPrefix2025, s, (byte)(sizeof(char[(sizeof(s) <= \
        COMP_LABEL_MAX_SZ + 1) ? (int)sizeof(s) : -1]) - 1)

#define COMP_OID(row) \
    row##k, { 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, \
              36 + WC_COMPOSITE_##row }

#define COMP_TLS(name)          WOLFSSL_COMPOSITE_SCHEME_##name, 0
#define COMP_TLS_CERT(name)     WOLFSSL_COMPOSITE_SCHEME_##name, 1

/* The ECDSA maximum is wc_ecc_sig_size_calc() of the curve size. */
static const wc_CompositeParams compParams[] = {
#ifdef WC_COMPOSITE_HAVE_MLDSA44_RSA2048_PSS_SHA256
    { COMP_LABEL("COMPSIG-MLDSA44-RSA2048-PSS-SHA256"), COMP_MLDSA44,
      COMP_RSA_PSS(2048, WC_HASH_TYPE_SHA256, WC_MGF1SHA256),
      WC_COMPOSITE_MLDSA44_RSA2048_PSS_SHA256, WC_HASH_TYPE_SHA256,
      COMP_OID(MLDSA44_RSA2048_PSS_SHA256),
      COMP_TLS(MLDSA44_RSA2048_PSS_SHA256) },
#endif
#ifdef WC_COMPOSITE_HAVE_MLDSA44_RSA2048_PKCS15_SHA256
    { COMP_LABEL("COMPSIG-MLDSA44-RSA2048-PKCS15-SHA256"), COMP_MLDSA44,
      COMP_RSA_PKCS15(2048, WC_HASH_TYPE_SHA256),
      WC_COMPOSITE_MLDSA44_RSA2048_PKCS15_SHA256, WC_HASH_TYPE_SHA256,
      COMP_OID(MLDSA44_RSA2048_PKCS15_SHA256),
      COMP_TLS_CERT(MLDSA44_RSA2048_PKCS15_SHA256) },
#endif
#ifdef WC_COMPOSITE_HAVE_MLDSA44_ED25519_SHA512
    { COMP_LABEL("COMPSIG-MLDSA44-Ed25519-SHA512"), COMP_MLDSA44, COMP_ED25519,
      WC_COMPOSITE_MLDSA44_ED25519_SHA512, WC_HASH_TYPE_SHA512,
      COMP_OID(MLDSA44_ED25519_SHA512),
      COMP_TLS(MLDSA44_ED25519_SHA512) },
#endif
#ifdef WC_COMPOSITE_HAVE_MLDSA44_ECDSA_P256_SHA256
    { COMP_LABEL("COMPSIG-MLDSA44-ECDSA-P256-SHA256"), COMP_MLDSA44,
      COMP_ECDSA(ECC_SECP256R1, 65, 72, WC_HASH_TYPE_SHA256),
      WC_COMPOSITE_MLDSA44_ECDSA_P256_SHA256, WC_HASH_TYPE_SHA256,
      COMP_OID(MLDSA44_ECDSA_P256_SHA256),
      COMP_TLS(MLDSA44_ECDSA_P256_SHA256) },
#endif
#ifdef WC_COMPOSITE_HAVE_MLDSA65_RSA3072_PSS_SHA512
    { COMP_LABEL("COMPSIG-MLDSA65-RSA3072-PSS-SHA512"), COMP_MLDSA65,
      COMP_RSA_PSS(3072, WC_HASH_TYPE_SHA256, WC_MGF1SHA256),
      WC_COMPOSITE_MLDSA65_RSA3072_PSS_SHA512, WC_HASH_TYPE_SHA512,
      COMP_OID(MLDSA65_RSA3072_PSS_SHA512),
      COMP_TLS(MLDSA65_RSA3072_PSS_SHA512) },
#endif
#ifdef WC_COMPOSITE_HAVE_MLDSA65_RSA3072_PKCS15_SHA512
    { COMP_LABEL("COMPSIG-MLDSA65-RSA3072-PKCS15-SHA512"), COMP_MLDSA65,
      COMP_RSA_PKCS15(3072, WC_HASH_TYPE_SHA256),
      WC_COMPOSITE_MLDSA65_RSA3072_PKCS15_SHA512, WC_HASH_TYPE_SHA512,
      COMP_OID(MLDSA65_RSA3072_PKCS15_SHA512),
      COMP_TLS_CERT(MLDSA65_RSA3072_PKCS15_SHA512) },
#endif
#ifdef WC_COMPOSITE_HAVE_MLDSA65_RSA4096_PSS_SHA512
    { COMP_LABEL("COMPSIG-MLDSA65-RSA4096-PSS-SHA512"), COMP_MLDSA65,
      COMP_RSA_PSS(4096, WC_HASH_TYPE_SHA384, WC_MGF1SHA384),
      WC_COMPOSITE_MLDSA65_RSA4096_PSS_SHA512, WC_HASH_TYPE_SHA512,
      COMP_OID(MLDSA65_RSA4096_PSS_SHA512),
      COMP_TLS(MLDSA65_RSA4096_PSS_SHA512) },
#endif
#ifdef WC_COMPOSITE_HAVE_MLDSA65_RSA4096_PKCS15_SHA512
    { COMP_LABEL("COMPSIG-MLDSA65-RSA4096-PKCS15-SHA512"), COMP_MLDSA65,
      COMP_RSA_PKCS15(4096, WC_HASH_TYPE_SHA384),
      WC_COMPOSITE_MLDSA65_RSA4096_PKCS15_SHA512, WC_HASH_TYPE_SHA512,
      COMP_OID(MLDSA65_RSA4096_PKCS15_SHA512),
      COMP_TLS_CERT(MLDSA65_RSA4096_PKCS15_SHA512) },
#endif
#ifdef WC_COMPOSITE_HAVE_MLDSA65_ECDSA_P256_SHA512
    { COMP_LABEL("COMPSIG-MLDSA65-ECDSA-P256-SHA512"), COMP_MLDSA65,
      COMP_ECDSA(ECC_SECP256R1, 65, 72, WC_HASH_TYPE_SHA256),
      WC_COMPOSITE_MLDSA65_ECDSA_P256_SHA512, WC_HASH_TYPE_SHA512,
      COMP_OID(MLDSA65_ECDSA_P256_SHA512),
      COMP_TLS(MLDSA65_ECDSA_P256_SHA512) },
#endif
#ifdef WC_COMPOSITE_HAVE_MLDSA65_ECDSA_P384_SHA512
    { COMP_LABEL("COMPSIG-MLDSA65-ECDSA-P384-SHA512"), COMP_MLDSA65,
      COMP_ECDSA(ECC_SECP384R1, 97, 104, WC_HASH_TYPE_SHA384),
      WC_COMPOSITE_MLDSA65_ECDSA_P384_SHA512, WC_HASH_TYPE_SHA512,
      COMP_OID(MLDSA65_ECDSA_P384_SHA512),
      COMP_TLS(MLDSA65_ECDSA_P384_SHA512) },
#endif
#ifdef WC_COMPOSITE_HAVE_MLDSA65_ED25519_SHA512
    { COMP_LABEL("COMPSIG-MLDSA65-Ed25519-SHA512"), COMP_MLDSA65, COMP_ED25519,
      WC_COMPOSITE_MLDSA65_ED25519_SHA512, WC_HASH_TYPE_SHA512,
      COMP_OID(MLDSA65_ED25519_SHA512),
      COMP_TLS(MLDSA65_ED25519_SHA512) },
#endif
#ifdef WC_COMPOSITE_HAVE_MLDSA87_ECDSA_P384_SHA512
    { COMP_LABEL("COMPSIG-MLDSA87-ECDSA-P384-SHA512"), COMP_MLDSA87,
      COMP_ECDSA(ECC_SECP384R1, 97, 104, WC_HASH_TYPE_SHA384),
      WC_COMPOSITE_MLDSA87_ECDSA_P384_SHA512, WC_HASH_TYPE_SHA512,
      COMP_OID(MLDSA87_ECDSA_P384_SHA512),
      COMP_TLS(MLDSA87_ECDSA_P384_SHA512) },
#endif
#ifdef WC_COMPOSITE_HAVE_MLDSA87_ED448_SHAKE256
    { COMP_LABEL("COMPSIG-MLDSA87-Ed448-SHAKE256"), COMP_MLDSA87, COMP_ED448,
      WC_COMPOSITE_MLDSA87_ED448_SHAKE256, WC_HASH_TYPE_SHAKE256,
      COMP_OID(MLDSA87_ED448_SHAKE256),
      COMP_TLS(MLDSA87_ED448_SHAKE256) },
#endif
#ifdef WC_COMPOSITE_HAVE_MLDSA87_RSA3072_PSS_SHA512
    { COMP_LABEL("COMPSIG-MLDSA87-RSA3072-PSS-SHA512"), COMP_MLDSA87,
      COMP_RSA_PSS(3072, WC_HASH_TYPE_SHA256, WC_MGF1SHA256),
      WC_COMPOSITE_MLDSA87_RSA3072_PSS_SHA512, WC_HASH_TYPE_SHA512,
      COMP_OID(MLDSA87_RSA3072_PSS_SHA512),
      COMP_TLS(MLDSA87_RSA3072_PSS_SHA512) },
#endif
#ifdef WC_COMPOSITE_HAVE_MLDSA87_RSA4096_PSS_SHA512
    { COMP_LABEL("COMPSIG-MLDSA87-RSA4096-PSS-SHA512"), COMP_MLDSA87,
      COMP_RSA_PSS(4096, WC_HASH_TYPE_SHA384, WC_MGF1SHA384),
      WC_COMPOSITE_MLDSA87_RSA4096_PSS_SHA512, WC_HASH_TYPE_SHA512,
      COMP_OID(MLDSA87_RSA4096_PSS_SHA512),
      COMP_TLS(MLDSA87_RSA4096_PSS_SHA512) },
#endif
#ifdef WC_COMPOSITE_HAVE_MLDSA87_ECDSA_P521_SHA512
    { COMP_LABEL("COMPSIG-MLDSA87-ECDSA-P521-SHA512"), COMP_MLDSA87,
      COMP_ECDSA(ECC_SECP521R1, 133, 141, WC_HASH_TYPE_SHA512),
      WC_COMPOSITE_MLDSA87_ECDSA_P521_SHA512, WC_HASH_TYPE_SHA512,
      COMP_OID(MLDSA87_ECDSA_P521_SHA512),
      COMP_TLS(MLDSA87_ECDSA_P521_SHA512) },
#endif
    { NULL, NULL, 0, { NULL, 0, 0, 0, 0, 0, 0, 0, 0 },
      { NULL, 0, 0, 0, 0, 0, 0, 0, 0 }, WC_COMPOSITE_NONE, 0, 0, { 0 }, 0, 0 }
};

static const wc_CompositeParams* compParamsGet(int type)
{
    const wc_CompositeParams* p = compParams;

    while ((p->label != NULL) && (p->type != type)) {
        p++;
    }
    return (p->label != NULL) ? p : NULL;
}

/* Hashes stay synchronous: only a component can resume after WC_PENDING_E. */
static int compHashDevId(const wc_CompositeKey* key)
{
#ifdef WOLFSSL_ASYNC_CRYPT
    (void)key;
    return INVALID_DEVID;
#else
    return key->devId;
#endif
}

static int compInitComponents(wc_CompositeKey* key)
{
    const wc_CompositeParams* p = key->params;
#ifdef WOLFSSL_ASYNC_CRYPT
    /* ML-DSA has no WC_ASYNC_DEV to resume on, so it stays synchronous. */
    int ret = p->first.ops->init(&key->first, &p->first, key->heap,
        INVALID_DEVID);
#else
    int ret = p->first.ops->init(&key->first, &p->first, key->heap,
        key->devId);
#endif

    if (ret == 0) {
        ret = p->second.ops->init(&key->second, &p->second, key->heap,
            key->devId);
        if (ret != 0) {
            p->first.ops->free(&key->first);
        }
    }
    if (ret == 0) {
        key->compInit = 1;
    }
    return ret;
}

static void compFreeComponents(wc_CompositeKey* key)
{
    if (key->compInit) {
        key->params->second.ops->free(&key->second);
        key->params->first.ops->free(&key->first);
        key->compInit = 0;
    }
    key->pubSet = 0;
    key->privSet = 0;
#ifdef WOLFSSL_ASYNC_CRYPT
    ForceZero(&key->scratch, sizeof(key->scratch));
#endif
}

static int compPubAlt(const wc_CompSigComp* c, const byte* in, word32 inSz)
{
    return (c->ops->altPub != NULL) && c->ops->altPub(c, in, inSz);
}

/* Empty the key, keeping its type. */
static int compReset(wc_CompositeKey* key)
{
    compFreeComponents(key);
    return compInitComponents(key);
}

static void compBuildMPrime(const wc_CompositeParams* p, const byte* ctx,
    byte ctxSz, const byte* ph, word32 phSz, byte* out, word32* outSz)
{
    word32 i = 0;

    XMEMCPY(out, p->prefix, COMP_PREFIX_SZ);
    i += COMP_PREFIX_SZ;
    XMEMCPY(out + i, p->label, p->labelSz);
    i += p->labelSz;
    out[i++] = ctxSz;
    if (ctxSz > 0) {
        XMEMCPY(out + i, ctx, ctxSz);
        i += ctxSz;
    }
    XMEMCPY(out + i, ph, phSz);
    *outSz = i + phSz;
}

int wc_CompositeKey_Init(wc_CompositeKey* key, void* heap, int devId)
{
    if (key == NULL) {
        return BAD_FUNC_ARG;
    }
    XMEMSET(key, 0, sizeof(*key));
    key->heap = heap;
    key->devId = devId;
    return 0;
}

#ifdef WOLF_PRIVATE_KEY_ID
int wc_CompositeKey_InitId(wc_CompositeKey* key, int type,
    const unsigned char* id, int len, void* heap, int devId)
{
    int ret = 0;

    if ((key == NULL) || ((id == NULL) && (len > 0)) ||
            (compParamsGet(type) == NULL)) {
        ret = BAD_FUNC_ARG;
    }
    if ((ret == 0) && ((len < 0) || (len > WC_COMPOSITE_MAX_ID_LEN))) {
        ret = BUFFER_E;
    }
    if (ret == 0) {
        ret = wc_CompositeKey_Init(key, heap, devId);
    }
    if ((ret == 0) && (len > 0)) {
        XMEMCPY(key->id, id, (size_t)len);
        key->idLen = len;
    }
    if (ret == 0) {
        ret = wc_CompositeKey_SetType(key, type);
    }
    return ret;
}

int wc_CompositeKey_InitLabel(wc_CompositeKey* key, int type,
    const char* label, void* heap, int devId)
{
    int labelLen = 0;
    int ret = 0;

    if ((key == NULL) || (label == NULL) || (compParamsGet(type) == NULL)) {
        ret = BAD_FUNC_ARG;
    }
    if (ret == 0) {
        labelLen = (int)XSTRLEN(label);
        if ((labelLen == 0) || (labelLen > WC_COMPOSITE_MAX_LABEL_LEN)) {
            ret = BUFFER_E;
        }
    }
    if (ret == 0) {
        ret = wc_CompositeKey_Init(key, heap, devId);
    }
    if (ret == 0) {
        XMEMCPY(key->label, label, (size_t)labelLen);
        key->labelLen = labelLen;
        ret = wc_CompositeKey_SetType(key, type);
    }
    return ret;
}
#endif

int wc_CompositeKey_SetType(wc_CompositeKey* key, int type)
{
    const wc_CompositeParams* p = compParamsGet(type);
    int ret = 0;

    if ((key == NULL) || (p == NULL)) {
        ret = BAD_FUNC_ARG;
    }
    if (ret == 0) {
        if (key->params != NULL) {
            compFreeComponents(key);
        }
        key->params = p;
        ret = compInitComponents(key);
        if (ret != 0) {
            key->params = NULL;
        }
    }
    return ret;
}

void wc_CompositeKey_Free(wc_CompositeKey* key)
{
    if ((key != NULL) && (key->params != NULL)) {
        compFreeComponents(key);
        key->params = NULL;
    }
}

#ifndef WC_NO_CONSTRUCTORS
wc_CompositeKey* wc_CompositeKey_New(void* heap, int devId)
{
    wc_CompositeKey* key = (wc_CompositeKey*)XMALLOC(sizeof(wc_CompositeKey),
        heap, DYNAMIC_TYPE_COMPOSITE);

    if (key != NULL) {
        (void)wc_CompositeKey_Init(key, heap, devId);
    }
    return key;
}

int wc_CompositeKey_Delete(wc_CompositeKey* key, wc_CompositeKey** key_p)
{
    void* heap;

    if (key == NULL) {
        return BAD_FUNC_ARG;
    }
    heap = key->heap;
    wc_CompositeKey_Free(key);
    XFREE(key, heap, DYNAMIC_TYPE_COMPOSITE);
    if (key_p != NULL) {
        *key_p = NULL;
    }
    return 0;
}
#endif /* !WC_NO_CONSTRUCTORS */

int wc_CompositeKey_GetType(const wc_CompositeKey* key)
{
    if (key == NULL) {
        return BAD_FUNC_ARG;
    }
    return (key->params != NULL) ? key->params->type : WC_COMPOSITE_NONE;
}

#ifdef WOLFSSL_ASYNC_CRYPT
WC_ASYNC_DEV* wc_CompositeKey_GetAsyncDev(wc_CompositeKey* key)
{
    WC_ASYNC_DEV* dev = NULL;

    if ((key == NULL) || (key->params == NULL)) {
        return NULL;
    }
    switch (key->params->second.algo) {
    #ifdef WC_COMPOSITE_USE_RSA
        case WC_COMPOSITE_ALGO_RSA_PSS:
        case WC_COMPOSITE_ALGO_RSA_PKCS15:
            dev = &key->second.rsa.asyncDev;
            break;
    #endif
    #ifdef WC_COMPOSITE_USE_ECC
        case WC_COMPOSITE_ALGO_ECDSA:
            dev = &key->second.ecc.asyncDev;
            break;
    #endif
    #ifdef WC_COMPOSITE_USE_ED25519
        case WC_COMPOSITE_ALGO_ED25519:
            dev = &key->second.ed25519.asyncDev;
            break;
    #endif
    #ifdef WC_COMPOSITE_USE_ED448
        case WC_COMPOSITE_ALGO_ED448:
            dev = &key->second.ed448.asyncDev;
            break;
    #endif
        default:
            break;
    }
    return dev;
}
#endif

int wc_CompositeKey_GetSigLen(const wc_CompositeKey* key, word32* len)
{
    if ((key == NULL) || (key->params == NULL) || (len == NULL)) {
        return BAD_FUNC_ARG;
    }
    *len = (word32)key->params->first.sigSz + key->params->second.sigSz;
    return 0;
}

static int compPubLen(wc_CompositeKey* key, word32* firstSz,
    word32* secondSz)
{
    const wc_CompositeParams* p = key->params;
    int ret = p->first.ops->exportPub(&key->first, &p->first, NULL, firstSz);

    if (ret == 0) {
        ret = p->second.ops->exportPub(&key->second, &p->second, NULL,
            secondSz);
    }
    return ret;
}

int wc_CompositeKey_GetPubLen(wc_CompositeKey* key, word32* len)
{
    word32 firstSz = 0;
    word32 secondSz = 0;
    int ret = 0;

    if ((key == NULL) || (key->params == NULL) || (len == NULL)) {
        ret = BAD_FUNC_ARG;
    }
    if ((ret == 0) && (!key->pubSet)) {
        ret = MISSING_KEY;
    }
    if (ret == 0) {
        ret = compPubLen(key, &firstSz, &secondSz);
    }
    if (ret == 0) {
        *len = firstSz + secondSz;
    }
    return ret;
}

int wc_CompositeKey_ImportPublic(wc_CompositeKey* key, const byte* in,
    word32 inSz)
{
    const wc_CompositeParams* p = NULL;
    word32 firstSz = 0;
    int touched = 0;
    int ret = 0;

    if ((key == NULL) || (key->params == NULL) || (in == NULL)) {
        ret = BAD_FUNC_ARG;
    }
    if (ret == 0) {
        p = key->params;
        firstSz = p->first.pubSz;
        if ((inSz <= firstSz) ||
                ((p->second.pubSz != 0) &&
                 (inSz - firstSz != p->second.pubSz) &&
                 !compPubAlt(&p->second, in + firstSz, inSz - firstSz))) {
            ret = BUFFER_E;
        }
    }
    if (ret == 0) {
        ret = compReset(key);
        touched = (ret == 0);
    }
    if (ret == 0) {
        ret = p->first.ops->importPub(&key->first, &p->first, in, firstSz);
    }
    if (ret == 0) {
        ret = p->second.ops->importPub(&key->second, &p->second, in + firstSz,
            inSz - firstSz);
    }
    if (ret == 0) {
        key->pubSet = 1;
    }
    else if (touched) {
        (void)compReset(key);
    }
    return ret;
}

int wc_CompositeKey_ExportPublic(wc_CompositeKey* key, byte* out,
    word32* outSz)
{
    const wc_CompositeParams* p = NULL;
    word32 firstSz = 0;
    word32 secondSz = 0;
    int ret = 0;

    if ((key == NULL) || (key->params == NULL) || (out == NULL) ||
            (outSz == NULL)) {
        ret = BAD_FUNC_ARG;
    }
    if ((ret == 0) && (!key->pubSet)) {
        ret = MISSING_KEY;
    }
    if (ret == 0) {
        p = key->params;
        ret = compPubLen(key, &firstSz, &secondSz);
    }
    if ((ret == 0) && (*outSz < firstSz + secondSz)) {
        *outSz = firstSz + secondSz;
        ret = BUFFER_E;
    }
    if (ret == 0) {
        ret = p->first.ops->exportPub(&key->first, &p->first, out, &firstSz);
    }
    if (ret == 0) {
        ret = p->second.ops->exportPub(&key->second, &p->second, out + firstSz,
            &secondSz);
    }
    if (ret == 0) {
        *outSz = firstSz + secondSz;
    }
    return ret;
}

#if defined(WC_COMPOSITE_SIGN) || defined(WC_COMPOSITE_VERIFY)
#define COMP_RESUME_SIGN    1
#define COMP_RESUME_VERIFY  2

/* Only a key on a device can pend, so only it keeps scratch between calls;
 * others get it per call and stay safe to share between threads. */
static wc_CompositeScratch* compKeptScratch(wc_CompositeKey* key)
{
#ifdef WOLFSSL_ASYNC_CRYPT
    if (key->devId != INVALID_DEVID) {
        return &key->scratch;
    }
#endif
    (void)key;
    return NULL;
}

/* Build M' into s, or on a resumed call check that the caller repeated it. */
static int compStart(const wc_CompositeParams* p, wc_CompositeScratch* s,
    byte op, const byte* ctx, byte ctxSz, const byte* ph, word32 phSz,
    const byte* sig, word32 sigSz)
{
    word32 i = COMP_PREFIX_SZ + p->labelSz;
    int ret = 0;

#ifdef WOLFSSL_ASYNC_CRYPT
    if (s->resume && ((s->resume != op) || (s->sig != sig) ||
            (s->sigLen != sigSz) || (s->mpSz != i + 1 + ctxSz + phSz) ||
            (s->mp[i] != ctxSz) ||
            ((ctxSz > 0) && (XMEMCMP(s->mp + i + 1, ctx, ctxSz) != 0)) ||
            (XMEMCMP(s->mp + i + 1 + ctxSz, ph, phSz) != 0))) {
        ret = BUSY_E;
    }
    if (!s->resume) {
        s->sig = sig;
        s->sigLen = sigSz;
    }
#else
    (void)op;
    (void)sig;
    (void)sigSz;
    (void)i;
    s->resume = 0;
#endif
    if (!s->resume) {
        s->again = 0;
        compBuildMPrime(p, ctx, ctxSz, ph, phSz, s->mp, &s->mpSz);
    }
    return ret;
}

#ifdef WOLF_CRYPTO_CB
/* A pending call that fell back to the components finishes there. */
static int compPendingLocal(const wc_CompositeKey* key)
{
#ifdef WOLFSSL_ASYNC_CRYPT
    return key->scratch.resume != 0;
#else
    (void)key;
    return 0;
#endif
}
#endif
#endif

#ifdef WC_COMPOSITE_SIGN
static int compPrivLen(wc_CompositeKey* key, word32* firstSz,
    word32* secondSz)
{
    const wc_CompositeParams* p = key->params;
    int ret = p->first.ops->exportPriv(&key->first, &p->first, NULL, firstSz);

    if (ret == 0) {
        ret = p->second.ops->exportPriv(&key->second, &p->second, NULL,
            secondSz);
    }
    return ret;
}

int wc_CompositeKey_GetPrivLen(wc_CompositeKey* key, word32* len)
{
    word32 firstSz = 0;
    word32 secondSz = 0;
    int ret = 0;

    if ((key == NULL) || (key->params == NULL) || (len == NULL)) {
        ret = BAD_FUNC_ARG;
    }
    if ((ret == 0) && (!key->privSet)) {
        ret = MISSING_KEY;
    }
    if (ret == 0) {
        ret = compPrivLen(key, &firstSz, &secondSz);
    }
    if (ret == 0) {
        *len = firstSz + secondSz;
    }
    return ret;
}

int wc_CompositeKey_MakeKey(wc_CompositeKey* key, WC_RNG* rng)
{
    const wc_CompositeParams* p = NULL;
    int touched = 0;
    int local = 1;
    int ret = 0;

    if ((key == NULL) || (key->params == NULL) || (rng == NULL)) {
        ret = BAD_FUNC_ARG;
    }
    if (ret == 0) {
        p = key->params;
        ret = compReset(key);
        touched = (ret == 0);
    }
#ifdef WOLF_CRYPTO_CB
    if (ret == 0) {
        ret = wc_CryptoCb_CompositeMakeKey(key, rng);
    #ifdef WC_CRYPTOCB_KEYGEN_ID_CHECK
        /* A key named on a device must not quietly become a software key. */
        if ((ret == WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE)) &&
                WC_CRYPTOCB_HAS_ID(key) &&
                wc_CryptoCb_HasPkDevice(key->devId)) {
            ret = NO_VALID_DEVID;
        }
    #endif
        local = (ret == WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE));
        if (local) {
            ret = 0;
        }
    }
#endif
#ifdef WOLF_CRYPTO_CB_ONLY_COMPOSITE
    if ((ret == 0) && local) {
        ret = NO_VALID_DEVID;
    }
#endif
    if ((ret == 0) && local) {
        ret = p->first.ops->makeKey(&key->first, &p->first, rng);
    }
    if ((ret == 0) && local) {
        ret = p->second.ops->makeKey(&key->second, &p->second, rng);
    }
    if ((ret == 0) && local) {
        key->pubSet = 1;
        key->privSet = 1;
    }
    if ((ret != 0) && touched) {
        (void)compReset(key);
    }
    return ret;
}

int wc_CompositeKey_ImportPrivate(wc_CompositeKey* key, const byte* in,
    word32 inSz)
{
    const wc_CompositeParams* p = NULL;
    word32 firstSz = 0;
    int touched = 0;
    int ret = 0;

    if ((key == NULL) || (key->params == NULL) || (in == NULL)) {
        ret = BAD_FUNC_ARG;
    }
    if (ret == 0) {
        p = key->params;
        firstSz = p->first.privSz;
        if ((inSz <= firstSz) ||
                ((p->second.privSz != 0) &&
                 (inSz - firstSz != p->second.privSz))) {
            ret = BUFFER_E;
        }
    }
    if (ret == 0) {
        ret = compReset(key);
        touched = (ret == 0);
    }
    if (ret == 0) {
        ret = p->first.ops->importPriv(&key->first, &p->first, in, firstSz);
    }
    if (ret == 0) {
        ret = p->second.ops->importPriv(&key->second, &p->second, in + firstSz,
            inSz - firstSz);
    }
    if (ret == 0) {
        key->pubSet = 1;
        key->privSet = 1;
    }
    else if (touched) {
        (void)compReset(key);
    }
    return ret;
}

int wc_CompositeKey_ExportPrivate(wc_CompositeKey* key, byte* out,
    word32* outSz)
{
    const wc_CompositeParams* p = NULL;
    word32 firstSz = 0;
    word32 secondSz = 0;
    int ret = 0;

    if ((key == NULL) || (key->params == NULL) || (out == NULL) ||
            (outSz == NULL)) {
        ret = BAD_FUNC_ARG;
    }
    if ((ret == 0) && (!key->privSet)) {
        ret = MISSING_KEY;
    }
    if (ret == 0) {
        p = key->params;
        ret = compPrivLen(key, &firstSz, &secondSz);
    }
    if ((ret == 0) && (*outSz < firstSz + secondSz)) {
        *outSz = firstSz + secondSz;
        ret = BUFFER_E;
    }
    if (ret == 0) {
        ret = p->first.ops->exportPriv(&key->first, &p->first, out, &firstSz);
        if (ret == 0) {
            ret = p->second.ops->exportPriv(&key->second, &p->second,
                out + firstSz, &secondSz);
        }
        if (ret == 0) {
            *outSz = firstSz + secondSz;
        }
        else {
            ForceZero(out, *outSz);
        }
    }
    return ret;
}

int wc_CompositeKey_CheckKey(wc_CompositeKey* key)
{
    const wc_CompositeParams* p = NULL;
    int ret = 0;

    if ((key == NULL) || (key->params == NULL)) {
        ret = BAD_FUNC_ARG;
    }
#ifdef WOLF_CRYPTO_CB
    if (ret == 0) {
        ret = wc_CryptoCb_CompositeCheckPrivKey(key);
        if (ret != WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE)) {
            return ret;
        }
        ret = 0;
    }
#endif
#ifdef WOLF_CRYPTO_CB_ONLY_COMPOSITE
    if (ret == 0) {
        ret = NO_VALID_DEVID;
    }
#endif
    if ((ret == 0) && (!key->privSet)) {
        ret = MISSING_KEY;
    }
    if (ret == 0) {
        p = key->params;
        ret = p->first.ops->check(&key->first, &p->first);
    }
    if (ret == 0) {
        ret = p->second.ops->check(&key->second, &p->second);
    }
    return ret;
}

static int compSign(wc_CompositeKey* key, const byte* ctx, byte ctxSz,
    const byte* ph, word32 phSz, byte* sig, word32* sigSz, WC_RNG* rng)
{
    const wc_CompositeParams* p = key->params;
    const byte* label = (const byte*)p->label;
    byte labelSz = p->labelSz;
    word32 firstSz = p->first.sigSz;
    int started = 0;
    int ret = 0;
    wc_CompositeScratch* s = NULL;
    WC_DECLARE_VAR(local, wc_CompositeScratch, 1, key->heap);

    if (*sigSz < firstSz + p->second.sigSz) {
        ret = BUFFER_E;
    }
    if (ret == 0) {
        s = compKeptScratch(key);
    }
    if ((ret == 0) && (s == NULL)) {
        WC_ALLOC_VAR_EX(local, wc_CompositeScratch, 1, key->heap,
            DYNAMIC_TYPE_TMP_BUFFER, ret = MEMORY_E);
        if (ret == 0) {
            s = local;
            s->resume = 0;
        }
    }
    if (ret == 0) {
        s->hashDevId = compHashDevId(key);
        ret = compStart(p, s, COMP_RESUME_SIGN, ctx, ctxSz, ph, phSz, sig,
            *sigSz);
        started = (ret == 0);
    }
    if ((ret == 0) && !s->resume) {
        ret = p->first.ops->sign(&key->first, &p->first, label, labelSz,
            s->mp, s->mpSz, sig, &firstSz, rng, s);
        s->sigSz = *sigSz - firstSz;
    }
    if (ret == 0) {
        s->resume = COMP_RESUME_SIGN;
        ret = p->second.ops->sign(&key->second, &p->second, label, labelSz,
            s->mp, s->mpSz, sig + firstSz, &s->sigSz, rng, s);
        s->again = (byte)(ret == WC_NO_ERR_TRACE(WC_PENDING_E));
    }
    if (ret == 0) {
        *sigSz = firstSz + s->sigSz;
    }
    if (started && (ret != WC_NO_ERR_TRACE(WC_PENDING_E))) {
        if (ret != 0) {
            /* Never leave a lone ML-DSA signature behind. */
            ForceZero(sig, *sigSz);
        }
        s->resume = 0;
    }

    WC_FREE_VAR_EX(local, key->heap, DYNAMIC_TYPE_TMP_BUFFER);
    return ret;
}

static int compSignArgs(wc_CompositeKey* key, const byte* ctx, byte ctxSz,
    const byte* sig, const word32* sigSz, const WC_RNG* rng)
{
    int ret = 0;

    if ((key == NULL) || (key->params == NULL) ||
            ((ctx == NULL) && (ctxSz > 0)) || (sig == NULL) ||
            (sigSz == NULL) || (rng == NULL)) {
        ret = BAD_FUNC_ARG;
    }
    return ret;
}

/* Offer the whole sign to the key's device, then sign per component. in is
 * the message, or PH(M) when preHash is set. */
static int compSignAny(wc_CompositeKey* key, const byte* ctx, byte ctxSz,
    const byte* in, word32 inSz, byte preHash, byte* sig, word32* sigSz,
    WC_RNG* rng)
{
    byte ph[COMP_PH_MAX_SZ];
    word32 phSz = sizeof(ph);
    int ret = 0;

#ifdef WOLF_CRYPTO_CB
    if (!compPendingLocal(key)) {
        ret = wc_CryptoCb_CompositeSign(key, ctx, ctxSz, in, inSz, preHash,
            sig, sigSz, rng);
        if (ret != WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE)) {
            return ret;
        }
        ret = 0;
    }
#endif
#ifdef WOLF_CRYPTO_CB_ONLY_COMPOSITE
    ret = NO_VALID_DEVID;
#endif
    if ((ret == 0) && !key->privSet) {
        ret = MISSING_KEY;
    }
    if ((ret == 0) && !preHash) {
        ret = wc_CompositeTypePreHash(key->params->type, in, inSz, ph, &phSz,
            key->heap, compHashDevId(key));
        in = ph;
        inSz = phSz;
    }
    if (ret == 0) {
        ret = compSign(key, ctx, ctxSz, in, inSz, sig, sigSz, rng);
    }
    return ret;
}

int wc_CompositeKey_Sign(wc_CompositeKey* key, const byte* ctx, byte ctxSz,
    byte* sig, word32* sigSz, const byte* msg, word32 msgSz, WC_RNG* rng)
{
    int ret = compSignArgs(key, ctx, ctxSz, sig, sigSz, rng);

    if (ret == 0) {
        ret = compSignAny(key, ctx, ctxSz, msg, msgSz, 0, sig, sigSz, rng);
    }
    return ret;
}

#ifdef WOLFSSL_ASYNC_CRYPT
int wc_CompositeKey_SignSync(wc_CompositeKey* key, byte* sig, word32* sigSz,
    const byte* msg, word32 msgSz, WC_RNG* rng)
{
    int ret = wc_CompositeKey_Sign(key, NULL, 0, sig, sigSz, msg, msgSz, rng);
    int waitRet;

    while (ret == WC_NO_ERR_TRACE(WC_PENDING_E)) {
        waitRet = compAsyncWait(ret, wc_CompositeKey_GetAsyncDev(key),
            WC_ASYNC_FLAG_CALL_AGAIN);
        if (waitRet == WC_NO_ERR_TRACE(WC_PENDING_E)) {
            waitRet = 0;
        }
        /* Called again even after a failed wait, to unwind the component. */
        ret = wc_CompositeKey_Sign(key, NULL, 0, sig, sigSz, msg, msgSz, rng);
        if ((waitRet != 0) && (ret != WC_NO_ERR_TRACE(WC_PENDING_E))) {
            if (ret == 0) {
                ForceZero(sig, *sigSz);
            }
            ret = waitRet;
        }
    }
    return ret;
}
#endif

int wc_CompositeKey_SignPreHash(wc_CompositeKey* key, const byte* ctx,
    byte ctxSz, byte* sig, word32* sigSz, const byte* ph, word32 phSz,
    WC_RNG* rng)
{
    int ret = compSignArgs(key, ctx, ctxSz, sig, sigSz, rng);

    if ((ret == 0) && ((ph == NULL) ||
            ((int)phSz !=
             wc_HashGetDigestSize((enum wc_HashType)key->params->phType)))) {
        ret = BAD_FUNC_ARG;
    }
    if (ret == 0) {
        ret = compSignAny(key, ctx, ctxSz, ph, phSz, 1, sig, sigSz, rng);
    }
    return ret;
}
#endif /* WC_COMPOSITE_SIGN */

#ifdef WC_COMPOSITE_VERIFY
static int compVerify(wc_CompositeKey* key, const byte* sig, word32 sigSz,
    const byte* ctx, byte ctxSz, const byte* ph, word32 phSz, int* res)
{
    const wc_CompositeParams* p = key->params;
    const byte* label = (const byte*)p->label;
    byte labelSz = p->labelSz;
    word32 firstSz = p->first.sigSz;
    int firstRes = 0;
    int started = 0;
    int ret = 0;
    wc_CompositeScratch* s = NULL;
    WC_DECLARE_VAR(local, wc_CompositeScratch, 1, key->heap);

    if ((sigSz <= firstSz) || (sigSz - firstSz > p->second.sigSz)) {
        ret = SIG_VERIFY_E;
    }
    if (ret == 0) {
        s = compKeptScratch(key);
    }
    if ((ret == 0) && (s == NULL)) {
        WC_ALLOC_VAR_EX(local, wc_CompositeScratch, 1, key->heap,
            DYNAMIC_TYPE_TMP_BUFFER, ret = MEMORY_E);
        if (ret == 0) {
            s = local;
            s->resume = 0;
        }
    }
    if (ret == 0) {
        s->hashDevId = compHashDevId(key);
        ret = compStart(p, s, COMP_RESUME_VERIFY, ctx, ctxSz, ph, phSz, sig,
            sigSz);
        started = (ret == 0);
    }
    if ((ret == 0) && !s->resume) {
        ret = p->first.ops->verify(&key->first, &p->first, label, labelSz,
            s->mp, s->mpSz, sig, firstSz, &firstRes, s);
        s->res = 0;
        s->resume = ((ret == 0) && (firstRes == 1)) ? COMP_RESUME_VERIFY : 0;
    }
    if ((ret == 0) && s->resume) {
        ret = p->second.ops->verify(&key->second, &p->second, label, labelSz,
            s->mp, s->mpSz, sig + firstSz, sigSz - firstSz, &s->res, s);
        s->again = (byte)(ret == WC_NO_ERR_TRACE(WC_PENDING_E));
    }
    if ((ret == 0) && s->resume && (s->res == 1)) {
        *res = 1;
    }
    if (started && (ret != WC_NO_ERR_TRACE(WC_PENDING_E))) {
        s->resume = 0;
    }

    WC_FREE_VAR_EX(local, key->heap, DYNAMIC_TYPE_TMP_BUFFER);
    return ret;
}

static int compVerifyArgs(wc_CompositeKey* key, const byte* sig,
    const byte* ctx, byte ctxSz, int* res)
{
    int ret = 0;

    if (res != NULL) {
        *res = 0;
    }
    if ((key == NULL) || (key->params == NULL) || (sig == NULL) ||
            ((ctx == NULL) && (ctxSz > 0)) || (res == NULL)) {
        ret = BAD_FUNC_ARG;
    }
    return ret;
}

/* As compSignAny, for verify. */
static int compVerifyAny(wc_CompositeKey* key, const byte* sig, word32 sigSz,
    const byte* ctx, byte ctxSz, const byte* in, word32 inSz, byte preHash,
    int* res)
{
    byte ph[COMP_PH_MAX_SZ];
    word32 phSz = sizeof(ph);
    int ret = 0;

#ifdef WOLF_CRYPTO_CB
    if (!compPendingLocal(key)) {
        ret = wc_CryptoCb_CompositeVerify(key, sig, sigSz, ctx, ctxSz, in,
            inSz, preHash, res);
        if (ret != WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE)) {
            return ret;
        }
        ret = 0;
    }
#endif
#ifdef WOLF_CRYPTO_CB_ONLY_COMPOSITE
    ret = NO_VALID_DEVID;
#endif
    if ((ret == 0) && !key->pubSet) {
        ret = MISSING_KEY;
    }
    if ((ret == 0) && !preHash) {
        ret = wc_CompositeTypePreHash(key->params->type, in, inSz, ph, &phSz,
            key->heap, compHashDevId(key));
        in = ph;
        inSz = phSz;
    }
    if (ret == 0) {
        ret = compVerify(key, sig, sigSz, ctx, ctxSz, in, inSz, res);
    }
    return ret;
}

int wc_CompositeKey_Verify(wc_CompositeKey* key, const byte* sig,
    word32 sigSz, const byte* ctx, byte ctxSz, const byte* msg, word32 msgSz,
    int* res)
{
    int ret = compVerifyArgs(key, sig, ctx, ctxSz, res);

    if (ret == 0) {
        ret = compVerifyAny(key, sig, sigSz, ctx, ctxSz, msg, msgSz, 0, res);
    }
    return ret;
}

int wc_CompositeKey_VerifyPreHash(wc_CompositeKey* key, const byte* sig,
    word32 sigSz, const byte* ctx, byte ctxSz, const byte* ph, word32 phSz,
    int* res)
{
    int ret = compVerifyArgs(key, sig, ctx, ctxSz, res);

    if ((ret == 0) && ((ph == NULL) ||
            ((int)phSz !=
             wc_HashGetDigestSize((enum wc_HashType)key->params->phType)))) {
        ret = BAD_FUNC_ARG;
    }
    if (ret == 0) {
        ret = compVerifyAny(key, sig, sigSz, ctx, ctxSz, ph, phSz, 1, res);
    }
    return ret;
}
#endif /* WC_COMPOSITE_VERIFY */

int wc_CompositeKey_CheckPubKey(wc_CompositeKey* key, const byte* pub,
    word32 pubSz)
{
    word32 sz = WC_COMPOSITE_MAX_PUB_SZ;
    word32 firstSz;
    int ret = 0;
    WC_DECLARE_VAR(exp, byte, WC_COMPOSITE_MAX_PUB_SZ, NULL);

    if ((key == NULL) || (key->params == NULL) || (pub == NULL)) {
        return BAD_FUNC_ARG;
    }
    WC_ALLOC_VAR_EX(exp, byte, WC_COMPOSITE_MAX_PUB_SZ, key->heap,
        DYNAMIC_TYPE_TMP_BUFFER, return MEMORY_E);
    ret = wc_CompositeKey_ExportPublic(key, exp, &sz);
    /* Compare an alternate encoding with ours in that encoding. */
    firstSz = key->params->first.pubSz;
    if ((ret == 0) && (pubSz > firstSz) &&
            (key->params->second.ops->exportAltPub != NULL) &&
            compPubAlt(&key->params->second, pub + firstSz, pubSz - firstSz)) {
        sz -= firstSz;
        ret = key->params->second.ops->exportAltPub(&key->second,
            exp + firstSz, &sz);
        sz += firstSz;
    }
    if ((ret == 0) && ((sz != pubSz) || (XMEMCMP(exp, pub, sz) != 0))) {
        ret = PUBLIC_KEY_E;
    }
    WC_FREE_VAR_EX(exp, key->heap, DYNAMIC_TYPE_TMP_BUFFER);
    return ret;
}

/* Take the type from the encoding; a typed key must already have it. */
static int compTypeFromOid(wc_CompositeKey* key, word32 oidSum, int* typed)
{
    int type = wc_CompositeTypeFromOid(oidSum);
    int ret = 0;

    *typed = 0;
    if (type == WC_COMPOSITE_NONE) {
        ret = ASN_PARSE_E;
    }
    else if (key->params == NULL) {
        ret = wc_CompositeKey_SetType(key, type);
        *typed = (ret == 0);
    }
    else if (key->params->type != type) {
        ret = ASN_PARSE_E;
    }
    return ret;
}

static void compUntype(wc_CompositeKey* key)
{
    compFreeComponents(key);
    key->params = NULL;
}

/* Empty the key after a failed decode, untyping it if the decode typed it.
 * Errors other than runtime ones become ASN_PARSE_E. */
static int compDecodeFail(wc_CompositeKey* key, int typed, int ret)
{
    if (typed) {
        compUntype(key);
    }
    else if (key->params != NULL) {
        (void)compReset(key);
    }
    if ((ret != WC_NO_ERR_TRACE(MEMORY_E)) &&
            (ret != WC_NO_ERR_TRACE(MP_MEM)) &&
            (ret != WC_NO_ERR_TRACE(WC_HW_E)) &&
            (ret != WC_NO_ERR_TRACE(WC_PENDING_E)) &&
            (ret != WC_NO_ERR_TRACE(BAD_STATE_E)) &&
            (ret != WC_NO_ERR_TRACE(NOT_COMPILED_IN)) &&
            (ret != WC_NO_ERR_TRACE(PUBLIC_KEY_E))) {
        ret = ASN_PARSE_E;
    }
    return ret;
}

int wc_CompositeKey_PublicKeyDecode(wc_CompositeKey* key, const byte* input,
    word32 inSz, word32* inOutIdx)
{
    const byte* pub = NULL;
    word32 pubSz = 0;
    word32 idx = 0;
    word32 end = 0;
    int keyType = ANONk;
    int len = 0;
    int typed = 0;
    int ret = 0;

    if ((key == NULL) || (input == NULL) || (inOutIdx == NULL) ||
            (*inOutIdx > inSz)) {
        return BAD_FUNC_ARG;
    }
    idx = *inOutIdx;
    end = *inOutIdx;
    ret = GetSequence(input, &end, &len, inSz);
    if (ret >= 0) {
        end += (word32)len;
        ret = DecodeAsymKeyPublic_Assign(input, &idx, end, &pub, &pubSz,
            &keyType);
    }
    if (ret == 0) {
        ret = compTypeFromOid(key, (word32)keyType, &typed);
    }
    /* pub follows the BIT STRING's unused-bits byte. */
    if ((ret == 0) && (pub[-1] != 0)) {
        ret = ASN_PARSE_E;
    }
    if (ret == 0) {
        ret = wc_CompositeKey_ImportPublic(key, pub, pubSz);
    }
    if (ret == 0) {
        *inOutIdx = idx;
    }
    else {
        ret = compDecodeFail(key, typed, ret);
    }
    return ret;
}

int wc_CompositeKey_PublicKeyToDer(wc_CompositeKey* key, byte* output,
    word32 inLen, int withAlg)
{
    word32 pubSz = WC_COMPOSITE_MAX_PUB_SZ;
    int ret = 0;
    WC_DECLARE_VAR(pub, byte, WC_COMPOSITE_MAX_PUB_SZ, NULL);

    if ((key == NULL) || (key->params == NULL)) {
        return BAD_FUNC_ARG;
    }
    WC_ALLOC_VAR_EX(pub, byte, WC_COMPOSITE_MAX_PUB_SZ, key->heap,
        DYNAMIC_TYPE_TMP_BUFFER, return MEMORY_E);
    ret = wc_CompositeKey_ExportPublic(key, pub, &pubSz);
    if (ret == 0) {
        ret = SetAsymKeyDerPublic(pub, pubSz, output, inLen,
            (int)key->params->oidSum, withAlg);
    }
    WC_FREE_VAR_EX(pub, key->heap, DYNAMIC_TYPE_TMP_BUFFER);
    return ret;
}

#ifdef WC_COMPOSITE_SIGN
int wc_CompositeKey_PrivateKeyDecode(wc_CompositeKey* key, const byte* input,
    word32 inSz, word32* inOutIdx)
{
    const byte* pub = NULL;
    word32 pubSz = 0;
    word32 idx = 0;
    word32 end = 0;
    word32 oid = 0;
    int len = 0;
    int typed = 0;
    int pkcs8 = 0;
    int ret = 0;

    if ((key == NULL) || (input == NULL) || (inOutIdx == NULL) ||
            (*inOutIdx > inSz)) {
        return BAD_FUNC_ARG;
    }
    idx = *inOutIdx;
    end = *inOutIdx;
    ret = GetSequence(input, &end, &len, inSz);
    if (ret >= 0) {
        end += (word32)len;
        ret = ToTraditionalInline_ex3(input, &idx, end, &oid, NULL, &pub,
            &pubSz);
    }
    if (ret >= 0) {
        word32 privSz = (word32)ret;

        pkcs8 = 1;
        ret = compTypeFromOid(key, oid, &typed);
        if (ret == 0) {
            ret = wc_CompositeKey_ImportPrivate(key, input + idx, privSz);
        }
    }
    /* The publicKey BIT STRING starts with a zero unused-bits byte. */
    if ((ret == 0) && (pub != NULL)) {
        if ((pubSz == 0) || (pub[0] != 0)) {
            ret = ASN_PARSE_E;
        }
        else {
            ret = wc_CompositeKey_CheckPubKey(key, pub + 1, pubSz - 1);
        }
    }
    if ((ret != 0) && (!pkcs8) && (key->params != NULL) &&
            (wc_CompositeKey_ImportPrivate(key, input + *inOutIdx,
                inSz - *inOutIdx) == 0)) {
        ret = 0;
        end = inSz;
    }
    if (ret == 0) {
        *inOutIdx = end;
    }
    else {
        ret = compDecodeFail(key, typed, ret);
    }
    return ret;
}

#ifdef HAVE_PKCS8
int wc_CompositeKey_PrivateKeyToDer(wc_CompositeKey* key, byte* output,
    word32 inLen)
{
    word32 privSz = WC_COMPOSITE_MAX_PRIV_SZ;
    word32 derSz = 0;
    int ret = 0;
    WC_DECLARE_VAR(priv, byte, WC_COMPOSITE_MAX_PRIV_SZ, NULL);

    if ((key == NULL) || (key->params == NULL)) {
        return BAD_FUNC_ARG;
    }
    WC_ALLOC_VAR_EX(priv, byte, WC_COMPOSITE_MAX_PRIV_SZ, key->heap,
        DYNAMIC_TYPE_TMP_BUFFER, return MEMORY_E);
    ret = wc_CompositeKey_ExportPrivate(key, priv, &privSz);
    if (ret == 0) {
        ret = wc_CreatePKCS8Key(NULL, &derSz, priv, privSz,
            (int)key->params->oidSum, NULL, 0);
        if (ret == WC_NO_ERR_TRACE(LENGTH_ONLY_E)) {
            ret = (int)derSz;
        }
    }
    /* wc_CreatePKCS8Key() does not check the output size. */
    if ((ret > 0) && (output != NULL)) {
        if (inLen < derSz) {
            ret = BUFFER_E;
        }
        else {
            ret = wc_CreatePKCS8Key(output, &derSz, priv, privSz,
                (int)key->params->oidSum, NULL, 0);
        }
    }
    ForceZero(priv, WC_COMPOSITE_MAX_PRIV_SZ);
    WC_FREE_VAR_EX(priv, key->heap, DYNAMIC_TYPE_TMP_BUFFER);
    return ret;
}
#endif
#endif /* WC_COMPOSITE_SIGN */

const char* wc_CompositeTypeToName(int type)
{
    const wc_CompositeParams* p = compParamsGet(type);

    return (p != NULL) ? p->label + COMP_LABEL_TAG_SZ : NULL;
}

int wc_CompositeTypeFromName(const char* name)
{
    const wc_CompositeParams* p = compParams;

    if (name == NULL) {
        return WC_COMPOSITE_NONE;
    }
    while ((p->label != NULL) &&
            (XSTRCMP(p->label + COMP_LABEL_TAG_SZ, name) != 0)) {
        p++;
    }
    return p->type;
}

int wc_CompositeTypeNext(int type)
{
    const wc_CompositeParams* p = compParams;

    if (type != WC_COMPOSITE_NONE) {
        p = compParamsGet(type);
        if (p == NULL) {
            return WC_COMPOSITE_NONE;
        }
        p++;
    }
    return p->type;
}

/* Returns the sentinel row when no row has oidSum. */
static const wc_CompositeParams* compParamsFromOid(word32 oidSum)
{
    const wc_CompositeParams* p = compParams;

    while ((p->label != NULL) && (p->oidSum != oidSum)) {
        p++;
    }
    return p;
}

int wc_CompositeTypeFromOid(word32 oidSum)
{
    return compParamsFromOid(oidSum)->type;
}

word32 wc_CompositeTypeToOid(int type)
{
    const wc_CompositeParams* p = compParamsGet(type);

    return (p != NULL) ? p->oidSum : 0;
}

int wc_CompositeTypeFromTlsScheme(word16 scheme)
{
    const wc_CompositeParams* p = compParams;

    /* Scheme 0 marks a row without a TLS scheme. */
    while ((p->label != NULL) && ((scheme == 0) || (p->tlsScheme != scheme))) {
        p++;
    }
    return p->type;
}

const byte* wc_CompositeOidFromSum(word32 oidSum, word32* oidSz)
{
    const wc_CompositeParams* p = compParamsFromOid(oidSum);

    if (p->label == NULL) {
        return NULL;
    }
    *oidSz = COMP_OID_SZ;
    return p->oid;
}

int wc_CompositeTypeGetInfo(int type, wc_CompositeInfo* info)
{
    const wc_CompositeParams* p = compParamsGet(type);

    if ((p == NULL) || (info == NULL)) {
        return BAD_FUNC_ARG;
    }
    info->firstAlgo = p->first.algo;
    info->firstParam = p->first.param;
    info->secondAlgo = p->second.algo;
    info->secondParam = p->second.param;
    info->phType = p->phType;
    info->maxSigSz = (word32)p->first.sigSz + p->second.sigSz;
    info->firstKeySz = p->first.keySz;
    info->secondKeySz = p->second.keySz;
    return 0;
}

int wc_CompositeTypeGetTlsScheme(int type, word16* scheme, int* certOnly)
{
    const wc_CompositeParams* p = compParamsGet(type);

    if (p == NULL) {
        return BAD_FUNC_ARG;
    }
    if (scheme != NULL) {
        *scheme = p->tlsScheme;
    }
    if (certOnly != NULL) {
        *certOnly = p->tlsCertOnly;
    }
    return 0;
}

int wc_CompositeTypePreHash(int type, const byte* msg, word32 msgSz,
    byte* ph, word32* phSz, void* heap, int devId)
{
    const wc_CompositeParams* p = compParamsGet(type);
    int ret = 0;

    if ((p == NULL) || ((msg == NULL) && (msgSz > 0)) || (ph == NULL) ||
            (phSz == NULL)) {
        ret = BAD_FUNC_ARG;
    }
    if (ret == 0) {
        ret = compHash(p->phType, msg, msgSz, ph, phSz, heap, devId);
    }
    return ret;
}

#endif /* WOLFSSL_HAVE_COMPOSITE_SIG */
