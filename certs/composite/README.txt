Composite ML-DSA (RFC 10073) test certificates for wolfSSL tests.

OpenSSL cannot create composite certificates, so wolfSSL generates these
with gen_composite.c. The keys are freshly generated on every run, so the
bytes differ each time.

Each of the three chains below has a self-signed root, an intermediate CA
and a leaf, all of the same algorithm:

  mldsa65-ecdsa-p256    MLDSA65-ECDSA-P256-SHA512, the default chain
  mldsa44-ed25519       MLDSA44-Ed25519-SHA512
  mldsa87-rsa4096-pss   MLDSA87-RSA4096-PSS-SHA512, the largest

Files per chain <c>:
  <c>-root-cert   root certificate (DER and PEM)
  <c>-ca-cert     intermediate CA certificate, signed by the root
  <c>-leaf-cert   leaf certificate for www.wolfssl.com, signed by the CA
  <c>-*-key       matching private key, PKCS #8
  <c>-chain.pem   the leaf followed by the intermediate

mldsa44-rsa2048-pkcs15 is a MLDSA44-RSA2048-PKCS15-SHA256 root that directly
signs a MLDSA65-ECDSA-P256-SHA512 leaf, so the leaf's signature algorithm
differs from its key's. Only the leaf key is included.

Regenerating:
  Build and install wolfSSL with at least
    --enable-mldsa --enable-composite-sigs --enable-ed25519
    --enable-certgen --enable-certext --enable-keygen (and HAVE_PKCS8)
  then, from the wolfSSL root:
    cc certs/composite/gen_composite.c -lwolfssl -o gen_composite
    (cd certs/composite && ../../gen_composite)

  "gen_composite r5 <dir>" instead writes the IETF hackathon r5 artifacts,
  a self-signed trust anchor and private key for each of the 16 algorithms.
