/* gen_composite.c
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

/* Generator for the composite ML-DSA test certificates; see README.txt. */

#include <wolfssl/options.h>
#include <wolfssl/wolfcrypt/settings.h>
#include <wolfssl/wolfcrypt/wc_composite.h>
#include <wolfssl/wolfcrypt/asn_public.h>
#include <wolfssl/wolfcrypt/random.h>
#include <stdio.h>
#include <string.h>

#if !defined(WOLFSSL_HAVE_COMPOSITE_SIG) || !defined(WC_COMPOSITE_SIGN) || \
    !defined(WOLFSSL_CERT_GEN) || !defined(WOLFSSL_CERT_EXT) || \
    !defined(WOLFSSL_KEY_GEN) || !defined(WOLFSSL_DER_TO_PEM) || \
    !defined(HAVE_PKCS8)
int main(void)
{
    fprintf(stderr, "wolfSSL lacks the features gen_composite needs; see "
                    "README.txt.\n");
    return 1;
}
#else

#define GEN_BUF_SZ  16384

static byte rootDer[GEN_BUF_SZ];
static byte caDer[GEN_BUF_SZ];
static byte leafDer[GEN_BUF_SZ];
static byte pem[2 * GEN_BUF_SZ];

static int writeFile(const char* name, const char* mode, const byte* buf,
    int sz)
{
    FILE* f = fopen(name, mode);
    int ret = -1;

    if (f != NULL) {
        if (fwrite(buf, 1, (size_t)sz, f) == (size_t)sz) {
            ret = 0;
        }
        if (fclose(f) != 0) {
            ret = -1;
        }
    }
    if (ret != 0) {
        fprintf(stderr, "cannot write %s\n", name);
    }
    return ret;
}

/* Write <base>.der and <base>.pem; append the PEM to chain when not NULL. */
static int writeDerPem(const char* base, const byte* der, int derSz,
    int pemType, const char* chain)
{
    char name[128];
    int pemSz;
    int ret;

    snprintf(name, sizeof(name), "%s.der", base);
    ret = writeFile(name, "wb", der, derSz);
    if (ret == 0) {
        pemSz = wc_DerToPem(der, (word32)derSz, pem, sizeof(pem), pemType);
        ret = (pemSz > 0) ? 0 : -1;
    }
    if (ret == 0) {
        snprintf(name, sizeof(name), "%s.pem", base);
        ret = writeFile(name, "wb", pem, pemSz);
    }
    if ((ret == 0) && (chain != NULL)) {
        ret = writeFile(chain, "ab", pem, pemSz);
    }
    return ret;
}

static wc_CompositeKey* newKey(int type, WC_RNG* rng)
{
    wc_CompositeKey* key = wc_CompositeKey_New(NULL, INVALID_DEVID);

    if ((key != NULL) && ((wc_CompositeKey_SetType(key, type) != 0) ||
            (wc_CompositeKey_MakeKey(key, rng) != 0))) {
        wc_CompositeKey_Delete(key, &key);
    }
    if (key == NULL) {
        fprintf(stderr, "cannot make a %s key\n", wc_CompositeTypeToName(type));
    }
    return key;
}

static int writeKey(const char* base, wc_CompositeKey* key)
{
    int sz = wc_CompositeKey_PrivateKeyToDer(key, leafDer, sizeof(leafDer));

    return (sz > 0) ? writeDerPem(base, leafDer, sz, PKCS8_PRIVATEKEY_TYPE,
        NULL) : -1;
}

/* Issue a cert for subj signed by iss, self-signed when issCert is NULL.
 * Returns the DER size. */
static int issue(byte* out, const char* ou, const char* cn, int isCA,
    wc_CompositeKey* subj, wc_CompositeKey* iss, const byte* issCert,
    int issCertSz, WC_RNG* rng)
{
    int sigType = (int)wc_CompositeTypeToOid(wc_CompositeKey_GetType(iss));
    Cert cert;
    int ret = wc_InitCert(&cert);

    if (ret == 0) {
        strncpy(cert.subject.country, "US", CTC_NAME_SIZE - 1);
        strncpy(cert.subject.state, "Montana", CTC_NAME_SIZE - 1);
        strncpy(cert.subject.locality, "Bozeman", CTC_NAME_SIZE - 1);
        strncpy(cert.subject.org, "wolfSSL", CTC_NAME_SIZE - 1);
        strncpy(cert.subject.unit, ou, CTC_NAME_SIZE - 1);
        strncpy(cert.subject.commonName, cn, CTC_NAME_SIZE - 1);
        cert.daysValid = 3650;
        cert.isCA = isCA;
        cert.sigType = sigType;
        ret = wc_SetKeyUsage(&cert, isCA ? "keyCertSign,cRLSign" :
            "digitalSignature");
    }
    if ((ret == 0) && !isCA) {
        ret = wc_SetExtKeyUsage(&cert, "serverAuth,clientAuth");
    }
    if (ret == 0) {
        ret = wc_SetSubjectKeyIdFromPublicKey_ex(&cert, COMPOSITE_TYPE, subj);
    }
    if (ret == 0) {
        ret = wc_SetAuthKeyIdFromPublicKey_ex(&cert, COMPOSITE_TYPE, iss);
    }
    if ((ret == 0) && (issCert != NULL)) {
        ret = wc_SetIssuerBuffer(&cert, issCert, issCertSz);
    }
    if (ret == 0) {
        ret = wc_MakeCert_ex(&cert, out, GEN_BUF_SZ, COMPOSITE_TYPE, subj,
            rng);
    }
    if (ret > 0) {
        ret = wc_SignCert_ex(cert.bodySz, sigType, out, GEN_BUF_SZ,
            COMPOSITE_TYPE, iss, rng);
    }
    if (ret <= 0) {
        fprintf(stderr, "cannot issue %s: %d\n", cn, ret);
        ret = -1;
    }
    return ret;
}

/* <p>-root, <p>-ca and <p>-leaf certs and keys, and <p>-chain.pem holding the
 * leaf then the CA. */
static int genChain(const char* p, int type, WC_RNG* rng)
{
    wc_CompositeKey* root = newKey(type, rng);
    wc_CompositeKey* ca = newKey(type, rng);
    wc_CompositeKey* leaf = newKey(type, rng);
    const char* ou = wc_CompositeTypeToName(type);
    char name[128];
    char chain[128];
    int rootSz = -1;
    int caSz = -1;
    int leafSz = -1;
    int ret = ((root != NULL) && (ca != NULL) && (leaf != NULL)) ? 0 : -1;

    snprintf(chain, sizeof(chain), "%s-chain.pem", p);
    remove(chain);
    if (ret == 0) {
        rootSz = issue(rootDer, ou, "wolfSSL composite root", 1, root, root,
            NULL, 0, rng);
    }
    if (rootSz > 0) {
        caSz = issue(caDer, ou, "wolfSSL composite CA", 1, ca, root, rootDer,
            rootSz, rng);
    }
    if (caSz > 0) {
        leafSz = issue(leafDer, ou, "www.wolfssl.com", 0, leaf, ca, caDer,
            caSz, rng);
    }
    ret = (leafSz > 0) ? 0 : -1;
    if (ret == 0) {
        snprintf(name, sizeof(name), "%s-root-cert", p);
        ret = writeDerPem(name, rootDer, rootSz, CERT_TYPE, NULL);
    }
    if (ret == 0) {
        snprintf(name, sizeof(name), "%s-leaf-cert", p);
        ret = writeDerPem(name, leafDer, leafSz, CERT_TYPE, chain);
    }
    if (ret == 0) {
        snprintf(name, sizeof(name), "%s-ca-cert", p);
        ret = writeDerPem(name, caDer, caSz, CERT_TYPE, chain);
    }
    if (ret == 0) {
        snprintf(name, sizeof(name), "%s-root-key", p);
        ret = writeKey(name, root);
    }
    if (ret == 0) {
        snprintf(name, sizeof(name), "%s-ca-key", p);
        ret = writeKey(name, ca);
    }
    if (ret == 0) {
        snprintf(name, sizeof(name), "%s-leaf-key", p);
        ret = writeKey(name, leaf);
    }
    wc_CompositeKey_Delete(leaf, NULL);
    wc_CompositeKey_Delete(ca, NULL);
    wc_CompositeKey_Delete(root, NULL);
    return ret;
}

/* A root and leaf of different rows, so the leaf's signature algorithm is not
 * its own key's. */
static int genMixed(const char* p, int rootType, int leafType, WC_RNG* rng)
{
    wc_CompositeKey* root = newKey(rootType, rng);
    wc_CompositeKey* leaf = newKey(leafType, rng);
    const char* ou = wc_CompositeTypeToName(rootType);
    char name[128];
    int rootSz = -1;
    int leafSz = -1;
    int ret = ((root != NULL) && (leaf != NULL)) ? 0 : -1;

    if (ret == 0) {
        rootSz = issue(rootDer, ou, "wolfSSL composite root", 1, root, root,
            NULL, 0, rng);
    }
    if (rootSz > 0) {
        leafSz = issue(leafDer, ou, "www.wolfssl.com", 0, leaf, root, rootDer,
            rootSz, rng);
    }
    ret = (leafSz > 0) ? 0 : -1;
    if (ret == 0) {
        snprintf(name, sizeof(name), "%s-root-cert", p);
        ret = writeDerPem(name, rootDer, rootSz, CERT_TYPE, NULL);
    }
    if (ret == 0) {
        snprintf(name, sizeof(name), "%s-leaf-cert", p);
        ret = writeDerPem(name, leafDer, leafSz, CERT_TYPE, NULL);
    }
    if (ret == 0) {
        snprintf(name, sizeof(name), "%s-leaf-key", p);
        ret = writeKey(name, leaf);
    }
    wc_CompositeKey_Delete(leaf, NULL);
    wc_CompositeKey_Delete(root, NULL);
    return ret;
}

/* Last arc of the composite OID 1.3.6.1.5.5.7.6.x in an SPKI. */
static int oidArc(const byte* spki, int sz)
{
    static const byte arc[] = { 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06 };
    int i;

    for (i = 0; i + (int)sizeof(arc) < sz; i++) {
        if (memcmp(spki + i, arc, sizeof(arc)) == 0) {
            return spki[i + (int)sizeof(arc)];
        }
    }
    return -1;
}

/* Hackathon r5 artifacts: a self-signed trust anchor and PKCS #8 key per row,
 * named id-<name>-<OID>_ta.der and _priv.der. */
static int genR5(const char* dir, WC_RNG* rng)
{
    char name[256];
    int type;
    int ret = 0;

    for (type = wc_CompositeTypeNext(WC_COMPOSITE_NONE);
            (ret == 0) && (type != WC_COMPOSITE_NONE);
            type = wc_CompositeTypeNext(type)) {
        wc_CompositeKey* key = newKey(type, rng);
        int sz = -1;
        int arc = -1;

        if (key != NULL) {
            sz = wc_CompositeKey_PublicKeyToDer(key, leafDer, sizeof(leafDer),
                1);
            arc = oidArc(leafDer, sz);
            sz = issue(rootDer, "composite r5", wc_CompositeTypeToName(type),
                1, key, key, NULL, 0, rng);
        }
        ret = ((sz > 0) && (arc > 0)) ? 0 : -1;
        if (ret == 0) {
            snprintf(name, sizeof(name), "%s/id-%s-1.3.6.1.5.5.7.6.%d_ta.der",
                dir, wc_CompositeTypeToName(type), arc);
            ret = writeFile(name, "wb", rootDer, sz);
        }
        if (ret == 0) {
            sz = wc_CompositeKey_PrivateKeyToDer(key, leafDer,
                sizeof(leafDer));
            snprintf(name, sizeof(name),
                "%s/id-%s-1.3.6.1.5.5.7.6.%d_priv.der", dir,
                wc_CompositeTypeToName(type), arc);
            ret = (sz > 0) ? writeFile(name, "wb", leafDer, sz) : -1;
        }
        wc_CompositeKey_Delete(key, NULL);
    }
    return ret;
}

int main(int argc, char** argv)
{
    WC_RNG rng;
    int ret = wc_InitRng(&rng);

    if ((ret == 0) && (argc == 3) && (strcmp(argv[1], "r5") == 0)) {
        ret = genR5(argv[2], &rng);
    }
    else if (ret == 0) {
        ret = genChain("mldsa65-ecdsa-p256",
            WC_COMPOSITE_MLDSA65_ECDSA_P256_SHA512, &rng);
        if (ret == 0) {
            ret = genChain("mldsa44-ed25519",
                WC_COMPOSITE_MLDSA44_ED25519_SHA512, &rng);
        }
        if (ret == 0) {
            ret = genChain("mldsa87-rsa4096-pss",
                WC_COMPOSITE_MLDSA87_RSA4096_PSS_SHA512, &rng);
        }
        if (ret == 0) {
            ret = genMixed("mldsa44-rsa2048-pkcs15",
                WC_COMPOSITE_MLDSA44_RSA2048_PKCS15_SHA256,
                WC_COMPOSITE_MLDSA65_ECDSA_P256_SHA512, &rng);
        }
    }
    else {
        fprintf(stderr, "wc_InitRng failed: %d\n", ret);
        return 1;
    }
    wc_FreeRng(&rng);
    if (ret != 0) {
        fprintf(stderr, "gen_composite failed\n");
    }
    return (ret == 0) ? 0 : 1;
}

#endif
