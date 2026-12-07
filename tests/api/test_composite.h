/* test_composite.h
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

#ifndef WOLFCRYPT_TEST_COMPOSITE_H
#define WOLFCRYPT_TEST_COMPOSITE_H

#include <tests/api/api_decl.h>

int test_wc_composite_kat(void);
int test_wc_composite_der(void);
int test_wc_composite_cert(void);
int test_wc_composite_cert_files(void);
int test_wc_composite_ctx_load(void);
int test_wc_composite_certgen(void);
int test_wc_composite_tls_chain(void);
int test_wc_composite_ocsp(void);
int test_wc_composite_tls13(void);
int test_wc_composite_tls13_sigalgs(void);
int test_wc_composite_tls13_enc_key(void);
int test_wc_composite_dtls13(void);
int test_wc_composite_tls13_pha(void);
int test_wc_composite_tls13_static_mem(void);
int test_wc_composite_dual_alg(void);
int test_wc_composite_async_resume(void);
int test_wc_composite_tls13_async(void);
int test_wc_composite_cryptocb(void);
int test_wc_composite_tls13_devkey(void);
int test_wc_composite_tls13_binding(void);
int test_wc_composite_roundtrip(void);
int test_wc_composite_sizes(void);
int test_wc_composite_names(void);
int test_wc_composite_bad_args(void);
int test_wc_composite_bad_keys(void);
int test_wc_composite_ossl_pkey(void);
int test_wc_composite_ossl_x509(void);

#define TEST_COMPOSITE_DECLS                                                   \
    TEST_DECL_GROUP("composite", test_wc_composite_kat),                       \
    TEST_DECL_GROUP("asn", test_wc_composite_der),                             \
    TEST_DECL_GROUP("asn", test_wc_composite_cert),                            \
    TEST_DECL_GROUP("asn", test_wc_composite_cert_files),                      \
    TEST_DECL_GROUP("ssl_cert", test_wc_composite_ctx_load),                   \
    TEST_DECL_GROUP("asn", test_wc_composite_certgen),                         \
    TEST_DECL_GROUP("tls", test_wc_composite_tls_chain),                       \
    TEST_DECL_GROUP("ocsp", test_wc_composite_ocsp),                           \
    TEST_DECL_GROUP("tls13", test_wc_composite_tls13),                         \
    TEST_DECL_GROUP("tls", test_wc_composite_tls13_sigalgs),                   \
    TEST_DECL_GROUP("tls13", test_wc_composite_tls13_enc_key),                 \
    TEST_DECL_GROUP("dtls13", test_wc_composite_dtls13),                       \
    TEST_DECL_GROUP("tls13", test_wc_composite_tls13_pha),                     \
    TEST_DECL_GROUP("tls13", test_wc_composite_tls13_static_mem),              \
    TEST_DECL_GROUP("asn", test_wc_composite_dual_alg),                        \
    TEST_DECL_GROUP("composite", test_wc_composite_async_resume),              \
    TEST_DECL_GROUP("tls13", test_wc_composite_tls13_async),                   \
    TEST_DECL_GROUP("composite", test_wc_composite_cryptocb),                  \
    TEST_DECL_GROUP("tls13", test_wc_composite_tls13_devkey),                  \
    TEST_DECL_GROUP("tls13", test_wc_composite_tls13_binding),                 \
    TEST_DECL_GROUP("composite", test_wc_composite_roundtrip),                 \
    TEST_DECL_GROUP("composite", test_wc_composite_sizes),                     \
    TEST_DECL_GROUP("composite", test_wc_composite_names),                     \
    TEST_DECL_GROUP("composite", test_wc_composite_bad_args),                  \
    TEST_DECL_GROUP("composite", test_wc_composite_bad_keys),                  \
    TEST_DECL_GROUP("evp_pkey", test_wc_composite_ossl_pkey),                  \
    TEST_DECL_GROUP("ossl_x509", test_wc_composite_ossl_x509)

#endif /* WOLFCRYPT_TEST_COMPOSITE_H */
