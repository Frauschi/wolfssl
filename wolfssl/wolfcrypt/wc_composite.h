/* wc_composite.h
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

#ifndef WOLF_CRYPT_WC_COMPOSITE_H
#define WOLF_CRYPT_WC_COMPOSITE_H

#include <wolfssl/wolfcrypt/types.h>

#ifdef WOLFSSL_HAVE_COMPOSITE_SIG

#include <wolfssl/wolfcrypt/random.h>
#include <wolfssl/wolfcrypt/hash.h>
#include <wolfssl/wolfcrypt/dilithium.h>
#ifndef NO_RSA
    #include <wolfssl/wolfcrypt/rsa.h>
#endif
#ifdef HAVE_ECC
    #include <wolfssl/wolfcrypt/ecc.h>
#endif
#ifdef HAVE_ED25519
    #include <wolfssl/wolfcrypt/ed25519.h>
#endif
#ifdef HAVE_ED448
    #include <wolfssl/wolfcrypt/ed448.h>
#endif

#ifdef __cplusplus
    extern "C" {
#endif

/* Values are stable: type n is OID 1.3.6.1.5.5.7.6.(36 + n). 11 and 14 are
 * reserved for the brainpool rows. */
enum wc_CompositeType {
    WC_COMPOSITE_NONE                          = 0,
    WC_COMPOSITE_MLDSA44_RSA2048_PSS_SHA256    = 1,
    WC_COMPOSITE_MLDSA44_RSA2048_PKCS15_SHA256 = 2,
    WC_COMPOSITE_MLDSA44_ED25519_SHA512        = 3,
    WC_COMPOSITE_MLDSA44_ECDSA_P256_SHA256     = 4,
    WC_COMPOSITE_MLDSA65_RSA3072_PSS_SHA512    = 5,
    WC_COMPOSITE_MLDSA65_RSA3072_PKCS15_SHA512 = 6,
    WC_COMPOSITE_MLDSA65_RSA4096_PSS_SHA512    = 7,
    WC_COMPOSITE_MLDSA65_RSA4096_PKCS15_SHA512 = 8,
    WC_COMPOSITE_MLDSA65_ECDSA_P256_SHA512     = 9,
    WC_COMPOSITE_MLDSA65_ECDSA_P384_SHA512     = 10,
    WC_COMPOSITE_MLDSA65_ED25519_SHA512        = 12,
    WC_COMPOSITE_MLDSA87_ECDSA_P384_SHA512     = 13,
    WC_COMPOSITE_MLDSA87_ED448_SHAKE256        = 15,
    WC_COMPOSITE_MLDSA87_RSA3072_PSS_SHA512    = 16,
    WC_COMPOSITE_MLDSA87_RSA4096_PSS_SHA512    = 17,
    WC_COMPOSITE_MLDSA87_ECDSA_P521_SHA512     = 18,
    WC_COMPOSITE_TYPE_MAX                      = 18
};

#if defined(BUILDING_WOLFSSL)
/* Every row with its OpenSSL short and long name: X(arg, row, sn, ln). */
#define WC_COMPOSITE_ROW_LIST(X, a) \
    X(a, MLDSA44_RSA2048_PSS_SHA256, \
        "id-mldsa44-rsa2048-pss-sha256", "ML-DSA-44-RSA2048-PSS-SHA256") \
    X(a, MLDSA44_RSA2048_PKCS15_SHA256, \
        "id-mldsa44-rsa2048-pkcs15-sha256", "ML-DSA-44-RSA2048-PKCS15-SHA256") \
    X(a, MLDSA44_ED25519_SHA512, \
        "id-mldsa44-ed25519-sha512", "ML-DSA-44-Ed25519-SHA512") \
    X(a, MLDSA44_ECDSA_P256_SHA256, \
        "id-mldsa44-ecdsa-p256-sha256", "ML-DSA-44-ECDSA-P256-SHA256") \
    X(a, MLDSA65_RSA3072_PSS_SHA512, \
        "id-mldsa65-rsa3072-pss-sha512", "ML-DSA-65-RSA3072-PSS-SHA512") \
    X(a, MLDSA65_RSA3072_PKCS15_SHA512, \
        "id-mldsa65-rsa3072-pkcs15-sha512", "ML-DSA-65-RSA3072-PKCS15-SHA512") \
    X(a, MLDSA65_RSA4096_PSS_SHA512, \
        "id-mldsa65-rsa4096-pss-sha512", "ML-DSA-65-RSA4096-PSS-SHA512") \
    X(a, MLDSA65_RSA4096_PKCS15_SHA512, \
        "id-mldsa65-rsa4096-pkcs15-sha512", "ML-DSA-65-RSA4096-PKCS15-SHA512") \
    X(a, MLDSA65_ECDSA_P256_SHA512, \
        "id-mldsa65-ecdsa-p256-sha512", "ML-DSA-65-ECDSA-P256-SHA512") \
    X(a, MLDSA65_ECDSA_P384_SHA512, \
        "id-mldsa65-ecdsa-p384-sha512", "ML-DSA-65-ECDSA-P384-SHA512") \
    X(a, MLDSA65_ED25519_SHA512, \
        "id-mldsa65-ed25519-sha512", "ML-DSA-65-Ed25519-SHA512") \
    X(a, MLDSA87_ECDSA_P384_SHA512, \
        "id-mldsa87-ecdsa-p384-sha512", "ML-DSA-87-ECDSA-P384-SHA512") \
    X(a, MLDSA87_ED448_SHAKE256, \
        "id-mldsa87-ed448-shake256", "ML-DSA-87-Ed448-SHAKE256") \
    X(a, MLDSA87_RSA3072_PSS_SHA512, \
        "id-mldsa87-rsa3072-pss-sha512", "ML-DSA-87-RSA3072-PSS-SHA512") \
    X(a, MLDSA87_RSA4096_PSS_SHA512, \
        "id-mldsa87-rsa4096-pss-sha512", "ML-DSA-87-RSA4096-PSS-SHA512") \
    X(a, MLDSA87_ECDSA_P521_SHA512, \
        "id-mldsa87-ecdsa-p521-sha512", "ML-DSA-87-ECDSA-P521-SHA512")
#endif

/* Component algorithms, as reported by wc_CompositeTypeGetInfo(). */
enum wc_CompositeAlgo {
    WC_COMPOSITE_ALGO_NONE        = 0,
    WC_COMPOSITE_ALGO_MLDSA       = 1,
    WC_COMPOSITE_ALGO_RSA_PSS     = 2,
    WC_COMPOSITE_ALGO_RSA_PKCS15  = 3,
    WC_COMPOSITE_ALGO_ECDSA       = 4,
    WC_COMPOSITE_ALGO_ED25519     = 5,
    WC_COMPOSITE_ALGO_ED448       = 6
};

#define WC_COMPOSITE_MAX_CTX_SZ     255

/* TLS 1.3 SignatureScheme values. Private use until IANA assigns them. */
#ifndef WOLFSSL_COMPOSITE_SCHEME_MLDSA65_ECDSA_P256_SHA512
    #define WOLFSSL_COMPOSITE_SCHEME_MLDSA65_ECDSA_P256_SHA512 0xFE40
#endif
#ifndef WOLFSSL_COMPOSITE_SCHEME_MLDSA65_ED25519_SHA512
    #define WOLFSSL_COMPOSITE_SCHEME_MLDSA65_ED25519_SHA512 0xFE41
#endif
#ifndef WOLFSSL_COMPOSITE_SCHEME_MLDSA44_ECDSA_P256_SHA256
    #define WOLFSSL_COMPOSITE_SCHEME_MLDSA44_ECDSA_P256_SHA256 0xFE42
#endif
#ifndef WOLFSSL_COMPOSITE_SCHEME_MLDSA65_ECDSA_P384_SHA512
    #define WOLFSSL_COMPOSITE_SCHEME_MLDSA65_ECDSA_P384_SHA512 0xFE43
#endif
#ifndef WOLFSSL_COMPOSITE_SCHEME_MLDSA87_ECDSA_P384_SHA512
    #define WOLFSSL_COMPOSITE_SCHEME_MLDSA87_ECDSA_P384_SHA512 0xFE44
#endif
#ifndef WOLFSSL_COMPOSITE_SCHEME_MLDSA87_ECDSA_P521_SHA512
    #define WOLFSSL_COMPOSITE_SCHEME_MLDSA87_ECDSA_P521_SHA512 0xFE45
#endif
#ifndef WOLFSSL_COMPOSITE_SCHEME_MLDSA44_ED25519_SHA512
    #define WOLFSSL_COMPOSITE_SCHEME_MLDSA44_ED25519_SHA512 0xFE46
#endif
#ifndef WOLFSSL_COMPOSITE_SCHEME_MLDSA87_ED448_SHAKE256
    #define WOLFSSL_COMPOSITE_SCHEME_MLDSA87_ED448_SHAKE256 0xFE47
#endif
#ifndef WOLFSSL_COMPOSITE_SCHEME_MLDSA44_RSA2048_PKCS15_SHA256
    #define WOLFSSL_COMPOSITE_SCHEME_MLDSA44_RSA2048_PKCS15_SHA256 0xFE48
#endif
#ifndef WOLFSSL_COMPOSITE_SCHEME_MLDSA65_RSA3072_PKCS15_SHA512
    #define WOLFSSL_COMPOSITE_SCHEME_MLDSA65_RSA3072_PKCS15_SHA512 0xFE49
#endif
#ifndef WOLFSSL_COMPOSITE_SCHEME_MLDSA65_RSA4096_PKCS15_SHA512
    #define WOLFSSL_COMPOSITE_SCHEME_MLDSA65_RSA4096_PKCS15_SHA512 0xFE4A
#endif
#ifndef WOLFSSL_COMPOSITE_SCHEME_MLDSA44_RSA2048_PSS_SHA256
    #define WOLFSSL_COMPOSITE_SCHEME_MLDSA44_RSA2048_PSS_SHA256 0xFE4B
#endif
#ifndef WOLFSSL_COMPOSITE_SCHEME_MLDSA65_RSA3072_PSS_SHA512
    #define WOLFSSL_COMPOSITE_SCHEME_MLDSA65_RSA3072_PSS_SHA512 0xFE4C
#endif
#ifndef WOLFSSL_COMPOSITE_SCHEME_MLDSA87_RSA3072_PSS_SHA512
    #define WOLFSSL_COMPOSITE_SCHEME_MLDSA87_RSA3072_PSS_SHA512 0xFE4D
#endif
#ifndef WOLFSSL_COMPOSITE_SCHEME_MLDSA65_RSA4096_PSS_SHA512
    #define WOLFSSL_COMPOSITE_SCHEME_MLDSA65_RSA4096_PSS_SHA512 0xFE4E
#endif
#ifndef WOLFSSL_COMPOSITE_SCHEME_MLDSA87_RSA4096_PSS_SHA512
    #define WOLFSSL_COMPOSITE_SCHEME_MLDSA87_RSA4096_PSS_SHA512 0xFE4F
#endif

#if !defined(WOLFSSL_MLDSA_NO_SIGN) && !defined(WOLFSSL_MLDSA_VERIFY_ONLY)
    #define WC_COMPOSITE_SIGN
#endif
#ifndef WOLFSSL_MLDSA_NO_VERIFY
    #define WC_COMPOSITE_VERIFY
#endif
/* After dilithium.h, which maps the legacy WOLFSSL_DILITHIUM_* names. */
#ifdef WOLFSSL_MLDSA_FIPS204_DRAFT
    #error "WOLFSSL_HAVE_COMPOSITE_SIG requires FIPS 204 ML-DSA"
#endif
#if defined(WC_COMPOSITE_SIGN) && defined(WOLFSSL_MLDSA_NO_MAKE_KEY)
    #error "WOLFSSL_HAVE_COMPOSITE_SIG signing requires ML-DSA keygen"
#endif
#if !defined(WC_COMPOSITE_VERIFY) && !defined(WOLFCRYPT_ONLY)
    #error "WOLFSSL_HAVE_COMPOSITE_SIG with TLS requires ML-DSA verification"
#endif

/* Traditional components compiled in. */
#if !defined(NO_RSA) && defined(WOLFSSL_KEY_TO_DER) && !defined(NO_CERTS)
    #if RSA_MIN_SIZE <= 2048 && RSA_MAX_SIZE >= 2048
        #define WC_COMPOSITE_RSA2048
    #endif
    #if RSA_MIN_SIZE <= 3072 && RSA_MAX_SIZE >= 3072
        #define WC_COMPOSITE_RSA3072
    #endif
    #if RSA_MIN_SIZE <= 4096 && RSA_MAX_SIZE >= 4096
        #define WC_COMPOSITE_RSA4096
    #endif
#endif
#if defined(HAVE_ECC) && defined(HAVE_ECC_SIGN) && \
    defined(HAVE_ECC_VERIFY) && defined(HAVE_ECC_KEY_IMPORT) && \
    defined(HAVE_ECC_KEY_EXPORT)
    #if (!defined(NO_ECC256) || defined(HAVE_ALL_CURVES)) && \
        ECC_MIN_KEY_SZ <= 256 && !defined(NO_SHA256)
        #define WC_COMPOSITE_P256
    #endif
    #if (defined(HAVE_ECC384) || defined(HAVE_ALL_CURVES)) && \
        ECC_MIN_KEY_SZ <= 384 && defined(WOLFSSL_SHA384)
        #define WC_COMPOSITE_P384
    #endif
    #if (defined(HAVE_ECC521) || defined(HAVE_ALL_CURVES)) && \
        ECC_MIN_KEY_SZ <= 521
        #define WC_COMPOSITE_P521
    #endif
#endif
#if defined(HAVE_ED25519) && defined(HAVE_ED25519_SIGN) && \
    defined(HAVE_ED25519_VERIFY) && defined(HAVE_ED25519_KEY_IMPORT) && \
    defined(HAVE_ED25519_KEY_EXPORT) && defined(HAVE_ED25519_MAKE_KEY)
    #define WC_COMPOSITE_ED25519
#endif
#if defined(HAVE_ED448) && defined(HAVE_ED448_SIGN) && \
    defined(HAVE_ED448_VERIFY) && defined(HAVE_ED448_KEY_IMPORT) && \
    defined(HAVE_ED448_KEY_EXPORT) && defined(WOLFSSL_SHAKE256)
    #define WC_COMPOSITE_ED448
#endif

/* Composite algorithms compiled in. */
#if !defined(WOLFSSL_NO_ML_DSA_44) && !defined(NO_SHA256)
    #if defined(WC_COMPOSITE_RSA2048) && defined(WC_RSA_PSS)
        #define WC_COMPOSITE_HAVE_MLDSA44_RSA2048_PSS_SHA256
    #endif
    #ifdef WC_COMPOSITE_RSA2048
        #define WC_COMPOSITE_HAVE_MLDSA44_RSA2048_PKCS15_SHA256
    #endif
    #ifdef WC_COMPOSITE_ED25519
        #define WC_COMPOSITE_HAVE_MLDSA44_ED25519_SHA512
    #endif
    #ifdef WC_COMPOSITE_P256
        #define WC_COMPOSITE_HAVE_MLDSA44_ECDSA_P256_SHA256
    #endif
#endif
#ifndef WOLFSSL_NO_ML_DSA_65
    #if defined(WC_COMPOSITE_RSA3072) && defined(WC_RSA_PSS) && \
        !defined(NO_SHA256)
        #define WC_COMPOSITE_HAVE_MLDSA65_RSA3072_PSS_SHA512
    #endif
    #if defined(WC_COMPOSITE_RSA3072) && !defined(NO_SHA256)
        #define WC_COMPOSITE_HAVE_MLDSA65_RSA3072_PKCS15_SHA512
    #endif
    #if defined(WC_COMPOSITE_RSA4096) && defined(WC_RSA_PSS) && \
        defined(WOLFSSL_SHA384)
        #define WC_COMPOSITE_HAVE_MLDSA65_RSA4096_PSS_SHA512
    #endif
    #if defined(WC_COMPOSITE_RSA4096) && defined(WOLFSSL_SHA384)
        #define WC_COMPOSITE_HAVE_MLDSA65_RSA4096_PKCS15_SHA512
    #endif
    #ifdef WC_COMPOSITE_P256
        #define WC_COMPOSITE_HAVE_MLDSA65_ECDSA_P256_SHA512
    #endif
    #ifdef WC_COMPOSITE_P384
        #define WC_COMPOSITE_HAVE_MLDSA65_ECDSA_P384_SHA512
    #endif
    #ifdef WC_COMPOSITE_ED25519
        #define WC_COMPOSITE_HAVE_MLDSA65_ED25519_SHA512
    #endif
#endif
#ifndef WOLFSSL_NO_ML_DSA_87
    #ifdef WC_COMPOSITE_P384
        #define WC_COMPOSITE_HAVE_MLDSA87_ECDSA_P384_SHA512
    #endif
    #ifdef WC_COMPOSITE_ED448
        #define WC_COMPOSITE_HAVE_MLDSA87_ED448_SHAKE256
    #endif
    #if defined(WC_COMPOSITE_RSA3072) && defined(WC_RSA_PSS) && \
        !defined(NO_SHA256)
        #define WC_COMPOSITE_HAVE_MLDSA87_RSA3072_PSS_SHA512
    #endif
    #if defined(WC_COMPOSITE_RSA4096) && defined(WC_RSA_PSS) && \
        defined(WOLFSSL_SHA384)
        #define WC_COMPOSITE_HAVE_MLDSA87_RSA4096_PSS_SHA512
    #endif
    #ifdef WC_COMPOSITE_P521
        #define WC_COMPOSITE_HAVE_MLDSA87_ECDSA_P521_SHA512
    #endif
#endif

/* Traditional component families used by a compiled algorithm. */
#if defined(WC_COMPOSITE_HAVE_MLDSA44_RSA2048_PSS_SHA256) || \
    defined(WC_COMPOSITE_HAVE_MLDSA44_RSA2048_PKCS15_SHA256) || \
    defined(WC_COMPOSITE_HAVE_MLDSA65_RSA3072_PSS_SHA512) || \
    defined(WC_COMPOSITE_HAVE_MLDSA65_RSA3072_PKCS15_SHA512) || \
    defined(WC_COMPOSITE_HAVE_MLDSA65_RSA4096_PSS_SHA512) || \
    defined(WC_COMPOSITE_HAVE_MLDSA65_RSA4096_PKCS15_SHA512) || \
    defined(WC_COMPOSITE_HAVE_MLDSA87_RSA3072_PSS_SHA512) || \
    defined(WC_COMPOSITE_HAVE_MLDSA87_RSA4096_PSS_SHA512)
    #define WC_COMPOSITE_USE_RSA
#endif
#if defined(WC_COMPOSITE_HAVE_MLDSA44_ECDSA_P256_SHA256) || \
    defined(WC_COMPOSITE_HAVE_MLDSA65_ECDSA_P256_SHA512) || \
    defined(WC_COMPOSITE_HAVE_MLDSA65_ECDSA_P384_SHA512) || \
    defined(WC_COMPOSITE_HAVE_MLDSA87_ECDSA_P384_SHA512) || \
    defined(WC_COMPOSITE_HAVE_MLDSA87_ECDSA_P521_SHA512)
    #define WC_COMPOSITE_USE_ECC
#endif
#if defined(WC_COMPOSITE_HAVE_MLDSA44_ED25519_SHA512) || \
    defined(WC_COMPOSITE_HAVE_MLDSA65_ED25519_SHA512)
    #define WC_COMPOSITE_USE_ED25519
#endif
#ifdef WC_COMPOSITE_HAVE_MLDSA87_ED448_SHAKE256
    #define WC_COMPOSITE_USE_ED448
#endif

#if !defined(WC_COMPOSITE_USE_RSA) && !defined(WC_COMPOSITE_USE_ECC) && \
    !defined(WC_COMPOSITE_USE_ED25519) && !defined(WC_COMPOSITE_USE_ED448)
    #error "WOLFSSL_HAVE_COMPOSITE_SIG: no algorithm has its components"
#endif

/* Largest component sizes among the compiled components. */
#define WC_COMPOSITE_MAX2(a, b)     (((a) > (b)) ? (a) : (b))
#if defined(WC_COMPOSITE_USE_RSA) && defined(WC_COMPOSITE_RSA4096)
    #define WC_COMPOSITE_RSA_MAX_BYTES  512
#elif defined(WC_COMPOSITE_USE_RSA) && defined(WC_COMPOSITE_RSA3072)
    #define WC_COMPOSITE_RSA_MAX_BYTES  384
#elif defined(WC_COMPOSITE_USE_RSA)
    #define WC_COMPOSITE_RSA_MAX_BYTES  256
#else
    #define WC_COMPOSITE_RSA_MAX_BYTES  0
#endif
#if defined(WC_COMPOSITE_USE_ECC) && defined(WC_COMPOSITE_P521)
    #define WC_COMPOSITE_ECC_MAX_BYTES  66
#elif defined(WC_COMPOSITE_USE_ECC) && defined(WC_COMPOSITE_P384)
    #define WC_COMPOSITE_ECC_MAX_BYTES  48
#elif defined(WC_COMPOSITE_USE_ECC)
    #define WC_COMPOSITE_ECC_MAX_BYTES  32
#else
    #define WC_COMPOSITE_ECC_MAX_BYTES  0
#endif
#ifdef WC_COMPOSITE_USE_ECC
    #define WC_COMPOSITE_ECC_SIG_EXTRA  (SIG_HEADER_SZ + ECC_MAX_PAD_SZ)
#else
    #define WC_COMPOSITE_ECC_SIG_EXTRA  0
#endif
#ifdef WC_COMPOSITE_USE_ED25519
    #define WC_COMPOSITE_ED25519_MAX_SZ ED25519_SIG_SIZE
#else
    #define WC_COMPOSITE_ED25519_MAX_SZ 0
#endif
#ifdef WC_COMPOSITE_USE_ED448
    #define WC_COMPOSITE_ED448_MAX_SZ   ED448_SIG_SIZE
#else
    #define WC_COMPOSITE_ED448_MAX_SZ   0
#endif
/* Bounds hold for any RSA exponent and prime split and an ECPrivateKey
 * that carries its public key. */
#define WC_COMPOSITE_SECOND_MAX_SZ(rsa, ecc) \
    WC_COMPOSITE_MAX2(rsa, WC_COMPOSITE_MAX2(ecc, \
        WC_COMPOSITE_MAX2(WC_COMPOSITE_ED25519_MAX_SZ, \
            WC_COMPOSITE_ED448_MAX_SZ)))

#define WC_COMPOSITE_MAX_SIG_SZ     (MLDSA_MAX_SIG_SIZE + \
    WC_COMPOSITE_SECOND_MAX_SZ(WC_COMPOSITE_RSA_MAX_BYTES, \
        2 * WC_COMPOSITE_ECC_MAX_BYTES + WC_COMPOSITE_ECC_SIG_EXTRA))
#define WC_COMPOSITE_MAX_PUB_SZ     (MLDSA_MAX_PUB_KEY_SIZE + \
    WC_COMPOSITE_SECOND_MAX_SZ(2 * WC_COMPOSITE_RSA_MAX_BYTES + 16, \
        2 * WC_COMPOSITE_ECC_MAX_BYTES + 1))
#define WC_COMPOSITE_MAX_PRIV_SZ    (MLDSA_SEED_SZ + \
    WC_COMPOSITE_SECOND_MAX_SZ(6 * WC_COMPOSITE_RSA_MAX_BYTES + 64, \
        3 * WC_COMPOSITE_ECC_MAX_BYTES + 32))
/* M': prefix, label, context length and context, PH(M). */
#define WC_COMPOSITE_MPRIME_MAX_SZ  (32 + 48 + 1 + WC_COMPOSITE_MAX_CTX_SZ + 64)

/* What sign and verify hand their components. Under WOLFSSL_ASYNC_CRYPT it
 * lives in the key, where a pending component reads it on a later call. */
typedef struct wc_CompositeScratch {
    byte        mp[WC_COMPOSITE_MPRIME_MAX_SZ];
    word32      mpSz;
    byte        digest[WC_MAX_DIGEST_SIZE];
    int         hashDevId; /* device of the component digests */
    word32      sigSz;  /* second signature's length */
    int         res;    /* second verify result */
#ifdef WC_COMPOSITE_USE_RSA
    byte        rsa[WC_COMPOSITE_RSA_MAX_BYTES];
#endif
    const byte* sig;    /* signature buffer of a pending call */
    word32      sigLen; /* and its size */
    byte        resume; /* first component of a sign or verify done */
    byte        again;  /* second component pending */
} wc_CompositeScratch;

typedef struct wc_CompositeParams wc_CompositeParams;

/* What a composite type is made of. */
typedef struct wc_CompositeInfo {
    int    firstAlgo;   /* enum wc_CompositeAlgo */
    int    firstParam;  /* ML-DSA level */
    int    secondAlgo;  /* enum wc_CompositeAlgo */
    int    secondParam; /* RSA modulus bits, ECC curve id, or 0 */
    int    phType;      /* enum wc_HashType of PH(M) */
    word32 maxSigSz;
    /* In bytes: WC_MLDSA_xx_KEY_SIZE, and the RSA modulus, ECC curve or
     * EdDSA key size. */
    word32 firstKeySz;
    word32 secondKeySz;
} wc_CompositeInfo;

#ifdef WOLF_PRIVATE_KEY_ID
    #define WC_COMPOSITE_MAX_ID_LEN     32
    #define WC_COMPOSITE_MAX_LABEL_LEN  32
#endif

typedef struct wc_CompositeMlDsa {
    wc_MlDsaKey key;
    byte        seed[MLDSA_SEED_SZ];
} wc_CompositeMlDsa;

typedef struct wc_CompositeKey {
    union {
        wc_CompositeMlDsa mldsa;
    } first;
    union {
    #ifdef WC_COMPOSITE_USE_RSA
        RsaKey rsa;
    #endif
    #ifdef WC_COMPOSITE_USE_ECC
        ecc_key ecc;
    #endif
    #ifdef WC_COMPOSITE_USE_ED25519
        ed25519_key ed25519;
    #endif
    #ifdef WC_COMPOSITE_USE_ED448
        ed448_key ed448;
    #endif
    } second;
    const wc_CompositeParams* params;
    void* heap;
    int   devId;
    byte  compInit;
    byte  pubSet;
    byte  privSet;
#ifdef WOLFSSL_ASYNC_CRYPT
    wc_CompositeScratch scratch;
#endif
#ifdef WOLF_PRIVATE_KEY_ID
    byte  id[WC_COMPOSITE_MAX_ID_LEN];
    int   idLen;
    char  label[WC_COMPOSITE_MAX_LABEL_LEN];
    int   labelLen;
#endif
} wc_CompositeKey;

/* With a crypto callback, key operations go whole to devId first and run per
 * component, each also on devId, when it returns CRYPTOCB_UNAVAILABLE. Under
 * WOLFSSL_ASYNC_CRYPT the ML-DSA component and the hashes stay in software.
 * WOLF_CRYPTO_CB_ONLY_COMPOSITE fails the fallback with NO_VALID_DEVID. */
WOLFSSL_API int  wc_CompositeKey_Init(wc_CompositeKey* key, void* heap,
    int devId);
WOLFSSL_API int  wc_CompositeKey_SetType(wc_CompositeKey* key, int type);
WOLFSSL_API void wc_CompositeKey_Free(wc_CompositeKey* key);
#ifndef WC_NO_CONSTRUCTORS
WOLFSSL_API wc_CompositeKey* wc_CompositeKey_New(void* heap, int devId);
WOLFSSL_API int  wc_CompositeKey_Delete(wc_CompositeKey* key,
    wc_CompositeKey** key_p);
#endif
WOLFSSL_API int  wc_CompositeKey_GetType(const wc_CompositeKey* key);
#ifdef WOLF_PRIVATE_KEY_ID
/* A key of type held by device devId under id or label, which must serve the
 * whole composite request. Import its public key to verify without the
 * device. BUFFER_E for an id over WC_COMPOSITE_MAX_ID_LEN, or a label empty
 * or over WC_COMPOSITE_MAX_LABEL_LEN; BAD_FUNC_ARG for a type not compiled. */
WOLFSSL_API int  wc_CompositeKey_InitId(wc_CompositeKey* key, int type,
    const unsigned char* id, int len, void* heap, int devId);
WOLFSSL_API int  wc_CompositeKey_InitLabel(wc_CompositeKey* key, int type,
    const char* label, void* heap, int devId);
#endif
#ifdef WOLFSSL_ASYNC_CRYPT
/* Device of the component a pending sign or verify waits on. */
WOLFSSL_API WC_ASYNC_DEV* wc_CompositeKey_GetAsyncDev(wc_CompositeKey* key);
#endif

#ifdef WC_COMPOSITE_SIGN
/* Waits out a pending component; a crypto callback is called until done. */
WOLFSSL_API int  wc_CompositeKey_MakeKey(wc_CompositeKey* key, WC_RNG* rng);
/* With a devId, Sign, Verify and their PreHash forms return WC_PENDING_E when
 * the traditional component pends. Repeat the call with the same arguments and
 * unchanged sig buffer to finish it; other sign and verify calls return BUSY_E
 * until then. MakeKey, SetType, an import or Free abandons it. */
WOLFSSL_API int  wc_CompositeKey_Sign(wc_CompositeKey* key, const byte* ctx,
    byte ctxSz, byte* sig, word32* sigSz, const byte* msg, word32 msgSz,
    WC_RNG* rng);
WOLFSSL_API int  wc_CompositeKey_SignPreHash(wc_CompositeKey* key,
    const byte* ctx, byte ctxSz, byte* sig, word32* sigSz, const byte* ph,
    word32 phSz, WC_RNG* rng);
#ifdef WOLFSSL_ASYNC_CRYPT
/* Sign with no context, waiting out a pending component as MakeKey does. */
WOLFSSL_LOCAL int wc_CompositeKey_SignSync(wc_CompositeKey* key, byte* sig,
    word32* sigSz, const byte* msg, word32 msgSz, WC_RNG* rng);
#endif
WOLFSSL_API int  wc_CompositeKey_ImportPrivate(wc_CompositeKey* key,
    const byte* in, word32 inSz);
WOLFSSL_API int  wc_CompositeKey_ExportPrivate(wc_CompositeKey* key,
    byte* out, word32* outSz);
WOLFSSL_API int  wc_CompositeKey_GetPrivLen(wc_CompositeKey* key,
    word32* len);
/* Checks each key pair. An RSA component is checked only with
 * WOLFSSL_RSA_KEY_CHECK; ML-DSA without its key check gives NOT_COMPILED_IN. */
WOLFSSL_API int  wc_CompositeKey_CheckKey(wc_CompositeKey* key);
#endif
#ifdef WC_COMPOSITE_VERIFY
/* res is 1 only when both components verify; an error return also rejects.
 * WC_PENDING_E is as for wc_CompositeKey_Sign. */
WOLFSSL_API int  wc_CompositeKey_Verify(wc_CompositeKey* key, const byte* sig,
    word32 sigSz, const byte* ctx, byte ctxSz, const byte* msg, word32 msgSz,
    int* res);
WOLFSSL_API int  wc_CompositeKey_VerifyPreHash(wc_CompositeKey* key,
    const byte* sig, word32 sigSz, const byte* ctx, byte ctxSz,
    const byte* ph, word32 phSz, int* res);
#endif
/* Import, decode and CheckPubKey also take a compressed ECDSA point with
 * HAVE_COMP_KEY, else NOT_COMPILED_IN. Export writes it uncompressed. */
WOLFSSL_API int  wc_CompositeKey_ImportPublic(wc_CompositeKey* key,
    const byte* in, word32 inSz);
WOLFSSL_API int  wc_CompositeKey_ExportPublic(wc_CompositeKey* key,
    byte* out, word32* outSz);
WOLFSSL_API int  wc_CompositeKey_GetPubLen(wc_CompositeKey* key, word32* len);
WOLFSSL_API int  wc_CompositeKey_GetSigLen(const wc_CompositeKey* key,
    word32* len);
/* PUBLIC_KEY_E when pub is not the key's public key. */
WOLFSSL_API int  wc_CompositeKey_CheckPubKey(wc_CompositeKey* key,
    const byte* pub, word32 pubSz);
/* Decoders type an untyped key from the OID and reject another type. They
 * stop at the end of the structure, so trailing data is left for the caller.
 * On failure the key is empty and typed as before. Malformed input gives
 * ASN_PARSE_E, an invalid public key ASN_PARSE_E or PUBLIC_KEY_E, and a v2
 * publicKey mismatch PUBLIC_KEY_E; runtime errors such as MEMORY_E pass
 * through. */
WOLFSSL_API int  wc_CompositeKey_PublicKeyDecode(wc_CompositeKey* key,
    const byte* input, word32 inSz, word32* inOutIdx);
WOLFSSL_API int  wc_CompositeKey_PublicKeyToDer(wc_CompositeKey* key,
    byte* output, word32 inLen, int withAlg);
#ifdef WC_COMPOSITE_SIGN
/* A typed key also takes the rest of the input as the bare key of
 * ImportPrivate, as a decrypted PKCS #8 key is held. */
WOLFSSL_API int  wc_CompositeKey_PrivateKeyDecode(wc_CompositeKey* key,
    const byte* input, word32 inSz, word32* inOutIdx);
#ifdef HAVE_PKCS8
WOLFSSL_API int  wc_CompositeKey_PrivateKeyToDer(wc_CompositeKey* key,
    byte* output, word32 inLen);
#endif
#endif

WOLFSSL_API const char* wc_CompositeTypeToName(int type);
WOLFSSL_API int  wc_CompositeTypeFromName(const char* name);
/* Next compiled type after type, starting from and ending with NONE. */
WOLFSSL_API int  wc_CompositeTypeNext(int type);
WOLFSSL_API int  wc_CompositeTypeGetInfo(int type, wc_CompositeInfo* info);
/* PH(M) of type, as Sign and Verify compute it. *phSz is the buffer size on
 * entry and the digest size on return, also with BUFFER_E. */
WOLFSSL_API int  wc_CompositeTypePreHash(int type, const byte* msg,
    word32 msgSz, byte* ph, word32* phSz, void* heap, int devId);
/* OID sums are the Key_Sum values, the same for key and signature; they
 * change with WOLFSSL_OLD_OID_SUM. */
WOLFSSL_API int  wc_CompositeTypeFromOid(word32 oidSum);
WOLFSSL_API word32 wc_CompositeTypeToOid(int type);
/* The TLS 1.3 SignatureScheme of a compiled type; certOnly is 1 for a
 * scheme only allowed in signature_algorithms_cert. Either may be NULL. */
WOLFSSL_TEST_VIS int wc_CompositeTypeGetTlsScheme(int type, word16* scheme,
    int* certOnly);
/* WC_COMPOSITE_NONE when no compiled type has the scheme. */
WOLFSSL_TEST_VIS int wc_CompositeTypeFromTlsScheme(word16 scheme);
WOLFSSL_LOCAL const byte* wc_CompositeOidFromSum(word32 oidSum,
    word32* oidSz);

#ifdef __cplusplus
    } /* extern "C" */
#endif

#endif /* WOLFSSL_HAVE_COMPOSITE_SIG */

#endif /* WOLF_CRYPT_WC_COMPOSITE_H */
