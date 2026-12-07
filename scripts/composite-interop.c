/* composite-interop.c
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

/* Composite ML-DSA (RFC 10073) interop driver; scripts/CompositeInterop.java
 * is the Bouncy Castle side. Each row is a directory named after its type.
 *
 *   composite-interop gen <dir>    write every compiled row
 *   composite-interop check <dir>  verify a peer's rows and sign with its keys
 *   composite-interop r5 <dir>     verify IETF hackathon *_ta.der and keys
 */

#include <wolfssl/options.h>
#include <wolfssl/ssl.h>
#include <wolfssl/wolfcrypt/asn.h>
#include <wolfssl/wolfcrypt/asn_public.h>
#include <wolfssl/wolfcrypt/random.h>
#include <wolfssl/wolfcrypt/wc_composite.h>

#include <dirent.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#define CI_BUF_SZ 32768
#define CI_PATH_SZ 1024

static const char ciMsg[] = "The quick brown fox jumps over the lazy dog.";
static const char ciCtx[] = "interop-ctx";

static byte ciDer[CI_BUF_SZ];
static byte ciTbs[CI_BUF_SZ];
static byte ciBuf[CI_BUF_SZ];

/* Read dir/name into a new buffer; 1 when the file is missing. */
static int ciRead(const char* dir, const char* name, byte** out, word32* sz)
{
    char path[CI_PATH_SZ];
    FILE* f;
    long len = -1;
    int ret = 0;

    *out = NULL;
    (void)snprintf(path, sizeof(path), "%s/%s", dir, name);
    f = fopen(path, "rb");
    if (f == NULL) {
        return 1;
    }
    if ((fseek(f, 0, SEEK_END) != 0) || ((len = ftell(f)) <= 0) ||
            (fseek(f, 0, SEEK_SET) != 0)) {
        ret = -1;
    }
    if ((ret == 0) && ((*out = (byte*)malloc((size_t)len)) == NULL)) {
        ret = -1;
    }
    if ((ret == 0) && (fread(*out, 1, (size_t)len, f) != (size_t)len)) {
        ret = -1;
    }
    (void)fclose(f);
    if (ret == 0) {
        *sz = (word32)len;
    }
    else {
        free(*out);
        *out = NULL;
    }
    return ret;
}

static int ciWrite(const char* dir, const char* name, const byte* buf, int sz)
{
    char path[CI_PATH_SZ];
    FILE* f;
    int ret = -1;

    (void)snprintf(path, sizeof(path), "%s/%s", dir, name);
    if ((sz > 0) && ((f = fopen(path, "wb")) != NULL)) {
        if (fwrite(buf, 1, (size_t)sz, f) == (size_t)sz) {
            ret = 0;
        }
        if (fclose(f) != 0) {
            ret = -1;
        }
    }
    return ret;
}

/* Sign the message; the signature size, or a negative error. */
static int ciSign(wc_CompositeKey* key, const char* ctx, byte* sig,
    WC_RNG* rng)
{
    word32 sz = CI_BUF_SZ;
    int ret;

    ret = wc_CompositeKey_Sign(key, (const byte*)ctx,
        (byte)(ctx != NULL ? XSTRLEN(ctx) : 0), sig, &sz,
        (const byte*)ciMsg, (word32)XSTRLEN(ciMsg), rng);
    return (ret == 0) ? (int)sz : ret;
}

static int ciVerify(wc_CompositeKey* key, const char* ctx, const byte* sig,
    word32 sz)
{
    int res = 0;
    int ret;

    ret = wc_CompositeKey_Verify(key, sig, sz, (const byte*)ctx,
        (byte)(ctx != NULL ? XSTRLEN(ctx) : 0), (const byte*)ciMsg,
        (word32)XSTRLEN(ciMsg), &res);
    if ((ret == 0) && (res != 1)) {
        ret = SIG_VERIFY_E;
    }
    return ret;
}

/* Self-signed CA certificate of key into ciDer; its size or an error. */
static int ciMakeCert(wc_CompositeKey* key, int type, WC_RNG* rng)
{
    Cert cert;
    int ret;

    ret = wc_InitCert(&cert);
    if (ret == 0) {
        (void)snprintf(cert.subject.commonName, CTC_NAME_SIZE, "%s",
            wc_CompositeTypeToName(type));
        (void)snprintf(cert.subject.org, CTC_NAME_SIZE, "wolfSSL interop");
        cert.isCA = 1;
        cert.daysValid = 3650;
        cert.sigType = (int)wc_CompositeTypeToOid(type);
        ret = wc_SetKeyUsage(&cert, "digitalSignature,keyCertSign,cRLSign");
    }
    if (ret == 0) {
        ret = wc_SetSubjectKeyIdFromPublicKey_ex(&cert, COMPOSITE_TYPE, key);
    }
    if (ret == 0) {
        ret = wc_SetAuthKeyIdFromPublicKey_ex(&cert, COMPOSITE_TYPE, key);
    }
    if (ret == 0) {
        ret = wc_MakeCert_ex(&cert, ciDer, CI_BUF_SZ, COMPOSITE_TYPE, key,
            rng);
    }
    if (ret > 0) {
        ret = wc_SignCert_ex(cert.bodySz, cert.sigType, ciDer, CI_BUF_SZ,
            COMPOSITE_TYPE, key, rng);
    }
    return ret;
}

static int ciMakeCsr(wc_CompositeKey* key, int type, WC_RNG* rng)
{
    Cert cert;
    int ret;

    ret = wc_InitCert(&cert);
    if (ret == 0) {
        (void)snprintf(cert.subject.commonName, CTC_NAME_SIZE, "%s csr",
            wc_CompositeTypeToName(type));
        cert.sigType = (int)wc_CompositeTypeToOid(type);
        ret = wc_MakeCertReq_ex(&cert, ciBuf, CI_BUF_SZ, COMPOSITE_TYPE, key);
    }
    if (ret > 0) {
        ret = wc_SignCert_ex(cert.bodySz, cert.sigType, ciBuf, CI_BUF_SZ,
            COMPOSITE_TYPE, key, rng);
    }
    return ret;
}

/* CRL issued by the certificate in ciDer, into ciBuf. */
static int ciMakeCrl(wc_CompositeKey* key, int type, int certSz, WC_RNG* rng)
{
    static const byte thisUpdate[] = "260101000000Z";
    static const byte nextUpdate[] = "491231235959Z";
    DecodedCert dc;
    byte issuer[512];
    word32 issuerSz = 0;
    int oid = (int)wc_CompositeTypeToOid(type);
    int ret;

    wc_InitDecodedCert(&dc, ciDer, (word32)certSz, NULL);
    ret = wc_ParseCert(&dc, CERT_TYPE, NO_VERIFY, NULL);
    if ((ret == 0) && ((dc.subjectRawLen <= 0) ||
            (dc.subjectRawLen > (int)sizeof(issuer) - 4))) {
        ret = BUFFER_E;
    }
    if (ret == 0) {
        issuer[issuerSz++] = ASN_SEQUENCE | ASN_CONSTRUCTED;
        if (dc.subjectRawLen > 255) {
            issuer[issuerSz++] = 0x82;
            issuer[issuerSz++] = (byte)(dc.subjectRawLen >> 8);
        }
        else if (dc.subjectRawLen > 127) {
            issuer[issuerSz++] = 0x81;
        }
        issuer[issuerSz++] = (byte)dc.subjectRawLen;
        XMEMCPY(issuer + issuerSz, dc.subjectRaw, (size_t)dc.subjectRawLen);
        issuerSz += (word32)dc.subjectRawLen;
    }
    wc_FreeDecodedCert(&dc);
    if (ret == 0) {
        ret = wc_MakeCRL_ex(issuer, issuerSz, thisUpdate, ASN_UTC_TIME,
            nextUpdate, ASN_UTC_TIME, NULL, NULL, 0, oid, 2, ciTbs,
            CI_BUF_SZ);
    }
    if (ret > 0) {
        ret = wc_SignCRL_ex2(ciTbs, ret, oid, ciBuf, CI_BUF_SZ,
            COMPOSITE_TYPE, key, rng);
    }
    return ret;
}

static int ciGenRow(const char* base, int type, WC_RNG* rng)
{
    char dir[CI_PATH_SZ];
    wc_CompositeKey key;
    int certSz = 0;
    int n;
    int ret;

    (void)snprintf(dir, sizeof(dir), "%s/%s", base,
        wc_CompositeTypeToName(type));
    (void)mkdir(dir, 0755);
    ret = wc_CompositeKey_Init(&key, NULL, INVALID_DEVID);
    if (ret == 0) {
        ret = wc_CompositeKey_SetType(&key, type);
    }
    if (ret == 0) {
        ret = wc_CompositeKey_MakeKey(&key, rng);
    }
    if ((ret == 0) &&
            ((n = wc_CompositeKey_PrivateKeyToDer(&key, ciBuf, CI_BUF_SZ)) <= 0
             || ciWrite(dir, "priv.der", ciBuf, n) != 0)) {
        ret = -1;
    }
    if ((ret == 0) &&
            ((n = wc_CompositeKey_PublicKeyToDer(&key, ciBuf, CI_BUF_SZ, 1))
                <= 0 || ciWrite(dir, "pub.der", ciBuf, n) != 0)) {
        ret = -1;
    }
    if ((ret == 0) && (((certSz = ciMakeCert(&key, type, rng)) <= 0) ||
            (ciWrite(dir, "cert.der", ciDer, certSz) != 0))) {
        ret = -1;
    }
    if ((ret == 0) && (((n = ciMakeCsr(&key, type, rng)) <= 0) ||
            (ciWrite(dir, "csr.der", ciBuf, n) != 0))) {
        ret = -1;
    }
    if ((ret == 0) && (((n = ciMakeCrl(&key, type, certSz, rng)) <= 0) ||
            (ciWrite(dir, "crl.der", ciBuf, n) != 0))) {
        ret = -1;
    }
    if ((ret == 0) && (ciWrite(dir, "msg.bin", (const byte*)ciMsg,
            (int)XSTRLEN(ciMsg)) != 0)) {
        ret = -1;
    }
    if ((ret == 0) && (((n = ciSign(&key, NULL, ciBuf, rng)) <= 0) ||
            (ciWrite(dir, "sig.bin", ciBuf, n) != 0))) {
        ret = -1;
    }
    if ((ret == 0) && (((n = ciSign(&key, ciCtx, ciBuf, rng)) <= 0) ||
            (ciWrite(dir, "sig_ctx.bin", ciBuf, n) != 0))) {
        ret = -1;
    }
    wc_CompositeKey_Free(&key);
    printf("gen,%s,%s\n", wc_CompositeTypeToName(type),
        (ret == 0) ? "ok" : "FAIL");
    return ret;
}

/* Load cert as its own CA and verify it, then load crl under it. */
static int ciCheckCert(const byte* cert, word32 certSz, const byte* crl,
    word32 crlSz, int* crlRet)
{
    WOLFSSL_CERT_MANAGER* cm;
    int ret;

    *crlRet = -1;
    cm = wolfSSL_CertManagerNew();
    if (cm == NULL) {
        return MEMORY_E;
    }
    ret = wolfSSL_CertManagerLoadCABuffer(cm, cert, (long)certSz,
        WOLFSSL_FILETYPE_ASN1);
    if (ret == WOLFSSL_SUCCESS) {
        ret = wolfSSL_CertManagerVerifyBuffer(cm, cert, (long)certSz,
            WOLFSSL_FILETYPE_ASN1);
    }
    if ((ret == WOLFSSL_SUCCESS) && (crl != NULL)) {
        *crlRet = wolfSSL_CertManagerEnableCRL(cm, 0);
        if (*crlRet == WOLFSSL_SUCCESS) {
            *crlRet = wolfSSL_CertManagerLoadCRLBuffer(cm, crl, (long)crlSz,
                WOLFSSL_FILETYPE_ASN1);
        }
        *crlRet = (*crlRet == WOLFSSL_SUCCESS) ? 0 : *crlRet;
    }
    wolfSSL_CertManagerFree(cm);
    return (ret == WOLFSSL_SUCCESS) ? 0 : ret;
}

/* Decode the private key, match it to pub and sign with it. When dir is
 * set, the signatures are written there for the peer to verify. */
static int ciCheckPriv(const byte* der, word32 derSz, const byte* pub,
    word32 pubSz, const char* dir, WC_RNG* rng)
{
    wc_CompositeKey key;
    word32 idx = 0;
    int n = 0;
    int ret;

    ret = wc_CompositeKey_Init(&key, NULL, INVALID_DEVID);
    if (ret == 0) {
        ret = wc_CompositeKey_PrivateKeyDecode(&key, der, derSz, &idx);
    }
    if (ret == 0) {
        ret = wc_CompositeKey_CheckPubKey(&key, pub, pubSz);
    }
    if ((ret == 0) && ((n = ciSign(&key, NULL, ciBuf, rng)) <= 0)) {
        ret = (n < 0) ? n : -1;
    }
    if ((ret == 0) && (dir != NULL) &&
            (ciWrite(dir, "wolf_sig.bin", ciBuf, n) != 0)) {
        ret = -1;
    }
    if ((ret == 0) && ((n = ciSign(&key, ciCtx, ciBuf, rng)) <= 0)) {
        ret = (n < 0) ? n : -1;
    }
    if ((ret == 0) && (dir != NULL) &&
            (ciWrite(dir, "wolf_sig_ctx.bin", ciBuf, n) != 0)) {
        ret = -1;
    }
    wc_CompositeKey_Free(&key);
    return ret;
}

/* Verify dir/name over the message with the public key, if present. */
static int ciCheckSig(wc_CompositeKey* key, const char* dir, const char* name,
    const char* ctx, int* found)
{
    byte* sig = NULL;
    word32 sigSz = 0;
    int ret;

    ret = ciRead(dir, name, &sig, &sigSz);
    *found = (ret != 1);
    if (ret == 0) {
        ret = ciVerify(key, ctx, sig, sigSz);
    }
    free(sig);
    return (ret == 1) ? 0 : ret;
}

static const char* ciRes(int ret)
{
    return (ret == 0) ? "ok" : "FAIL";
}

/* The DER files every peer writes for a row. */
#define CI_FILES 5
static const char* ciNames[CI_FILES] = {
    "cert.der", "csr.der", "crl.der", "pub.der", "priv.der"
};

static int ciCheckRow(const char* base, const char* row, WC_RNG* rng)
{
    char dir[CI_PATH_SZ];
    byte* f[CI_FILES];
    word32 sz[CI_FILES];
    word32 idx = 0;
    DecodedCert dc;
    DecodedCert req;
    wc_CompositeKey key;
    int certRet = -1, csrRet = -1, crlRet = -1, pubRet = -1, privRet = -1;
    int sigRet = -1, ctxRet = -1, peerRet = 0, ctxPeerRet = 0;
    int found = 0, peerFound = 0, ctxPeerFound = 0;
    int ret = 0;
    int i;

    (void)snprintf(dir, sizeof(dir), "%s/%s", base, row);
    for (i = 0; i < CI_FILES; i++) {
        if (ciRead(dir, ciNames[i], &f[i], &sz[i]) != 0) {
            printf("check,%s,missing %s\n", row, ciNames[i]);
            ret = -1;
        }
    }
    if (ret == 0) {
        certRet = ciCheckCert(f[0], sz[0], f[2], sz[2], &crlRet);
        wc_InitDecodedCert(&dc, f[0], sz[0], NULL);
        ret = wc_ParseCert(&dc, CERT_TYPE, NO_VERIFY, NULL);
        if (ret != 0) {
            printf("check,%s,cert parse %d\n", row, ret);
            wc_FreeDecodedCert(&dc);
        }
        else if (wc_CompositeTypeFromOid(dc.signatureOID) !=
                wc_CompositeTypeFromName(row)) {
            certRet = (certRet == 0) ? -1 : certRet;
        }
    }
    if (ret == 0) {
        /* The CSR must carry the certificate's key. */
        wc_InitDecodedCert(&req, f[1], sz[1], NULL);
        csrRet = wc_ParseCert(&req, CERTREQ_TYPE, VERIFY, NULL);
        if ((csrRet == 0) && ((req.pubKeySize != dc.pubKeySize) ||
                (XMEMCMP(req.publicKey, dc.publicKey, dc.pubKeySize) != 0))) {
            csrRet = -1;
        }
        wc_FreeDecodedCert(&req);
        ret = wc_CompositeKey_Init(&key, NULL, INVALID_DEVID);
        if (ret == 0) {
            pubRet = wc_CompositeKey_PublicKeyDecode(&key, f[3], sz[3], &idx);
            if (pubRet == 0) {
                pubRet = wc_CompositeKey_CheckPubKey(&key, dc.publicKey,
                    dc.pubKeySize);
            }
            if (pubRet == 0) {
                sigRet = ciCheckSig(&key, dir, "sig.bin", NULL, &found);
                sigRet = found ? sigRet : -1;
                ctxRet = ciCheckSig(&key, dir, "sig_ctx.bin", ciCtx, &found);
                ctxRet = found ? ctxRet : -1;
                peerRet = ciCheckSig(&key, dir, "bc_sig.bin", NULL,
                    &peerFound);
                ctxPeerRet = ciCheckSig(&key, dir, "bc_sig_ctx.bin", ciCtx,
                    &ctxPeerFound);
                if (peerFound != ctxPeerFound) {
                    peerRet = -1;
                }
                peerRet = (peerRet != 0) ? peerRet : ctxPeerRet;
            }
            wc_CompositeKey_Free(&key);
        }
        privRet = ciCheckPriv(f[4], sz[4], dc.publicKey, dc.pubKeySize, dir,
            rng);
        wc_FreeDecodedCert(&dc);
    }
    if (ret == 0) {
        printf("check,%s,cert=%s,csr=%s,crl=%s,pub=%s,priv=%s,sig=%s,"
            "sig_ctx=%s,peer_sig=%s,certSz=%u\n", row, ciRes(certRet),
            ciRes(csrRet), ciRes(crlRet), ciRes(pubRet), ciRes(privRet),
            ciRes(sigRet), ciRes(ctxRet),
            (peerFound || ctxPeerFound) ? ciRes(peerRet) : "none", sz[0]);
        if ((certRet | csrRet | crlRet | pubRet | privRet | sigRet | ctxRet |
                peerRet) != 0) {
            ret = -1;
        }
    }
    for (i = 0; i < CI_FILES; i++) {
        free(f[i]);
    }
    return ret;
}

/* The id-alg arc of a hackathon file name, or -1 when it is not a composite
 * row this build has (arc to type as in enum wc_CompositeType). */
static int ciArc(const char* name)
{
    const char* p = XSTRSTR(name, "1.3.6.1.5.5.7.6.");
    int arc;

    if (p == NULL) {
        return -1;
    }
    arc = atoi(p + 16);
    return (wc_CompositeTypeToName(arc - 36) != NULL) ? arc : -1;
}

static int ciCheckR5(const char* dir, const char* name, WC_RNG* rng)
{
    char priv[CI_PATH_SZ];
    byte* ta = NULL;
    byte* key = NULL;
    word32 taSz = 0;
    word32 keySz = 0;
    DecodedCert dc;
    int keyRet = 1;
    int crlRet;
    int ret;

    ret = ciRead(dir, name, &ta, &taSz);
    if (ret == 0) {
        ret = ciCheckCert(ta, taSz, NULL, 0, &crlRet);
    }
    (void)snprintf(priv, sizeof(priv), "%.*s_priv.der",
        (int)(XSTRLEN(name) - 7), name);
    if ((ret == 0) && ((keyRet = ciRead(dir, priv, &key, &keySz)) == 0)) {
        wc_InitDecodedCert(&dc, ta, taSz, NULL);
        keyRet = wc_ParseCert(&dc, CERT_TYPE, NO_VERIFY, NULL);
        if (keyRet == 0) {
            keyRet = ciCheckPriv(key, keySz, dc.publicKey, dc.pubKeySize,
                NULL, rng);
        }
        wc_FreeDecodedCert(&dc);
    }
    printf("r5,%s,ta=%s,priv=%s\n", name, ciRes(ret),
        (keyRet == 1) ? "none" : ciRes(keyRet));
    free(ta);
    free(key);
    return ((ret == 0) && (keyRet != 1)) ? keyRet : ret;
}

static int ciEach(const char* dir, int mode, WC_RNG* rng)
{
    DIR* d;
    struct dirent* e;
    size_t n;
    int seen = 0;
    int fails = 0;

    d = opendir(dir);
    if (d == NULL) {
        printf("cannot open %s\n", dir);
        return 1;
    }
    while ((e = readdir(d)) != NULL) {
        if (e->d_name[0] == '.') {
            continue;
        }
        n = XSTRLEN(e->d_name);
        if (mode == 'c') {
            seen++;
            fails += (ciCheckRow(dir, e->d_name, rng) != 0);
        }
        else if ((ciArc(e->d_name) > 0) && (n > 7) &&
                (XSTRCMP(e->d_name + n - 7, "_ta.der") == 0)) {
            seen++;
            fails += (ciCheckR5(dir, e->d_name, rng) != 0);
        }
    }
    (void)closedir(d);
    printf("%d of %d failed\n", fails, seen);
    return ((seen == 0) || (fails != 0)) ? 1 : 0;
}

int main(int argc, char** argv)
{
    WC_RNG rng;
    int type;
    int ret = 0;

    if ((argc != 3) || ((XSTRCMP(argv[1], "gen") != 0) &&
            (XSTRCMP(argv[1], "check") != 0) &&
            (XSTRCMP(argv[1], "r5") != 0))) {
        printf("usage: %s gen|check|r5 <dir>\n", argv[0]);
        return 2;
    }
    if ((wolfSSL_Init() != WOLFSSL_SUCCESS) || (wc_InitRng(&rng) != 0)) {
        return 1;
    }
    if (XSTRCMP(argv[1], "gen") == 0) {
        (void)mkdir(argv[2], 0755);
        for (type = wc_CompositeTypeNext(WC_COMPOSITE_NONE);
                type != WC_COMPOSITE_NONE; type = wc_CompositeTypeNext(type)) {
            if (ciGenRow(argv[2], type, &rng) != 0) {
                ret = 1;
            }
        }
    }
    else {
        ret = ciEach(argv[2], argv[1][0], &rng);
    }
    (void)wc_FreeRng(&rng);
    (void)wolfSSL_Cleanup();
    return ret;
}
