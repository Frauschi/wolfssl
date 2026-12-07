/*!
    \ingroup COMPOSITE

    \brief Initializes a composite key object with no type. Set the type
    with wc_CompositeKey_SetType() or let a decoder take it from the OID.

    With a crypto callback on devId, key operations are offered whole to
    the device first and run per component, each also on devId, when the
    callback returns CRYPTOCB_UNAVAILABLE. Under WOLFSSL_ASYNC_CRYPT the
    ML-DSA component and the hashes stay in software. With
    WOLF_CRYPTO_CB_ONLY_COMPOSITE the per-component fallback fails with
    NO_VALID_DEVID.

    \return 0 on success.
    \return BAD_FUNC_ARG if key is NULL.

    \param [out] key Pointer to the wc_CompositeKey to initialize.
    \param [in] heap Heap hint for dynamic memory allocation. May be NULL.
    \param [in] devId Device identifier for crypto callbacks. Use
    INVALID_DEVID for software only.

    _Example_
    \code
    wc_CompositeKey key;
    WC_RNG rng;
    byte sig[WC_COMPOSITE_MAX_SIG_SZ];
    word32 sigSz = sizeof(sig);
    byte msg[] = "message";
    int res = 0;
    int ret;

    ret = wc_InitRng(&rng);
    if (ret == 0)
        ret = wc_CompositeKey_Init(&key, NULL, INVALID_DEVID);
    if (ret == 0)
        ret = wc_CompositeKey_SetType(&key,
            WC_COMPOSITE_MLDSA65_ECDSA_P256_SHA512);
    if (ret == 0)
        ret = wc_CompositeKey_MakeKey(&key, &rng);
    if (ret == 0)
        ret = wc_CompositeKey_Sign(&key, NULL, 0, sig, &sigSz, msg,
            sizeof(msg), &rng);
    if (ret == 0)
        ret = wc_CompositeKey_Verify(&key, sig, sigSz, NULL, 0, msg,
            sizeof(msg), &res);
    if ((ret == 0) && (res != 1)) {
        // signature rejected
    }
    wc_CompositeKey_Free(&key);
    wc_FreeRng(&rng);
    \endcode

    \sa wc_CompositeKey_SetType
    \sa wc_CompositeKey_Free
    \sa wc_CompositeKey_New
*/
int wc_CompositeKey_Init(wc_CompositeKey* key, void* heap, int devId);

/*!
    \ingroup COMPOSITE

    \brief Sets the composite type of a key and initializes its two
    components. A key that already has a type is emptied first.

    \return 0 on success.
    \return BAD_FUNC_ARG if key is NULL or type is not compiled in.
    \return Other negative value if a component fails to initialize. The
    key is then left with no type.

    \param [in,out] key Initialized composite key.
    \param [in] type One of enum wc_CompositeType.

    _Example_
    \code
    See wc_CompositeKey_Init() for a complete example.
    \endcode

    \sa wc_CompositeKey_Init
    \sa wc_CompositeKey_GetType
    \sa wc_CompositeTypeNext
*/
int wc_CompositeKey_SetType(wc_CompositeKey* key, int type);

/*!
    \ingroup COMPOSITE

    \brief Frees the components of a key and clears its type. Safe to call
    with NULL or on a key with no type. Abandons a pending sign or verify.

    \param [in,out] key Composite key to free.

    \sa wc_CompositeKey_Init
    \sa wc_CompositeKey_Delete
*/
void wc_CompositeKey_Free(wc_CompositeKey* key);

/*!
    \ingroup COMPOSITE

    \brief Allocates and initializes a composite key with no type. Release
    it with wc_CompositeKey_Delete(). Not available with
    WC_NO_CONSTRUCTORS.

    \return Pointer to the new key on success.
    \return NULL if allocation fails.

    \param [in] heap Heap hint for dynamic memory allocation. May be NULL.
    \param [in] devId Device identifier for crypto callbacks, as for
    wc_CompositeKey_Init().

    \sa wc_CompositeKey_Delete
    \sa wc_CompositeKey_Init
*/
wc_CompositeKey* wc_CompositeKey_New(void* heap, int devId);

/*!
    \ingroup COMPOSITE

    \brief Frees a key made with wc_CompositeKey_New() and releases its
    memory. Not available with WC_NO_CONSTRUCTORS.

    \return 0 on success.
    \return BAD_FUNC_ARG if key is NULL.

    \param [in] key Key returned by wc_CompositeKey_New().
    \param [out] key_p If not NULL, set to NULL.

    \sa wc_CompositeKey_New
*/
int wc_CompositeKey_Delete(wc_CompositeKey* key, wc_CompositeKey** key_p);

/*!
    \ingroup COMPOSITE

    \brief Returns the composite type of a key.

    \return The enum wc_CompositeType value of the key.
    \return WC_COMPOSITE_NONE if the key has no type.
    \return BAD_FUNC_ARG if key is NULL.

    \param [in] key Composite key.

    \sa wc_CompositeKey_SetType
*/
int wc_CompositeKey_GetType(const wc_CompositeKey* key);

/*!
    \ingroup COMPOSITE

    \brief Initializes a key of the given type that is held by device devId
    under a binary id. The device must serve the whole composite request.
    To verify without the device, import the public key. Only available
    with WOLF_PRIVATE_KEY_ID.

    \return 0 on success.
    \return BAD_FUNC_ARG if key is NULL, id is NULL with len > 0, or type
    is not compiled in.
    \return BUFFER_E if len is negative or over WC_COMPOSITE_MAX_ID_LEN.
    \return Other negative value from wc_CompositeKey_SetType().

    \param [out] key Composite key to initialize.
    \param [in] type One of enum wc_CompositeType.
    \param [in] id Key identifier on the device. May be NULL if len is 0.
    \param [in] len Length of id in bytes.
    \param [in] heap Heap hint for dynamic memory allocation. May be NULL.
    \param [in] devId Device identifier of the crypto callback.

    \sa wc_CompositeKey_InitLabel
    \sa wc_CompositeKey_Init
*/
int wc_CompositeKey_InitId(wc_CompositeKey* key, int type,
    const unsigned char* id, int len, void* heap, int devId);

/*!
    \ingroup COMPOSITE

    \brief Initializes a key of the given type that is held by device devId
    under a label, as wc_CompositeKey_InitId() does for an id. Only
    available with WOLF_PRIVATE_KEY_ID.

    \return 0 on success.
    \return BAD_FUNC_ARG if key or label is NULL, or type is not compiled
    in.
    \return BUFFER_E if label is empty or longer than
    WC_COMPOSITE_MAX_LABEL_LEN.
    \return Other negative value from wc_CompositeKey_SetType().

    \param [out] key Composite key to initialize.
    \param [in] type One of enum wc_CompositeType.
    \param [in] label NUL-terminated key label on the device.
    \param [in] heap Heap hint for dynamic memory allocation. May be NULL.
    \param [in] devId Device identifier of the crypto callback.

    \sa wc_CompositeKey_InitId
*/
int wc_CompositeKey_InitLabel(wc_CompositeKey* key, int type,
    const char* label, void* heap, int devId);

/*!
    \ingroup COMPOSITE

    \brief Returns the async device of the traditional component, which is
    the one a pending sign or verify waits on. Only available with
    WOLFSSL_ASYNC_CRYPT.

    \return Pointer to the component's WC_ASYNC_DEV.
    \return NULL if key is NULL or has no type.

    \param [in] key Composite key.

    \sa wc_CompositeKey_Sign
*/
WC_ASYNC_DEV* wc_CompositeKey_GetAsyncDev(wc_CompositeKey* key);

/*!
    \ingroup COMPOSITE

    \brief Generates a new key pair for both components of a typed key.
    The ML-DSA private key is kept as its 32-byte seed. A pending component
    is waited out, and a crypto callback is called again until it is done.
    Only available with WC_COMPOSITE_SIGN.

    \return 0 on success.
    \return BAD_FUNC_ARG if key or rng is NULL, or key has no type.
    \return NOT_COMPILED_IN for an RSA component without WOLFSSL_KEY_GEN.
    \return NO_VALID_DEVID with WOLF_CRYPTO_CB_ONLY_COMPOSITE when the
    device does not make the key, or with WC_CRYPTOCB_KEYGEN_ID_CHECK when
    a key with an id or label is not made by its device.
    \return Other negative value from the RNG, a component or the crypto
    callback. The key is then empty and keeps its type.

    \param [in,out] key Typed composite key.
    \param [in] rng Initialized random number generator.

    _Example_
    \code
    See wc_CompositeKey_Init() for a complete example.
    \endcode

    \sa wc_CompositeKey_SetType
    \sa wc_CompositeKey_Sign
*/
int wc_CompositeKey_MakeKey(wc_CompositeKey* key, WC_RNG* rng);

/*!
    \ingroup COMPOSITE

    \brief Signs msg with both components. The signature is the ML-DSA
    signature followed by the traditional one. On failure no partial
    signature is left in sig. Only available with WC_COMPOSITE_SIGN.

    With a devId, this function, wc_CompositeKey_SignPreHash(),
    wc_CompositeKey_Verify() and wc_CompositeKey_VerifyPreHash() return
    WC_PENDING_E when the traditional component pends. Repeat the call
    with the same arguments and an unchanged sig buffer to finish it;
    other sign and verify calls on the key return BUSY_E until then.
    wc_CompositeKey_MakeKey(), wc_CompositeKey_SetType(), an import or
    wc_CompositeKey_Free() abandons it.

    \return 0 on success, with *sigSz set to the signature length.
    \return BAD_FUNC_ARG if key, sig, sigSz or rng is NULL, key has no
    type, or ctx is NULL with ctxSz > 0.
    \return MISSING_KEY if the key has no private key.
    \return BUFFER_E if *sigSz is less than wc_CompositeKey_GetSigLen().
    \return MEMORY_E if allocating scratch memory fails.
    \return WC_PENDING_E or BUSY_E as described above.
    \return NO_VALID_DEVID with WOLF_CRYPTO_CB_ONLY_COMPOSITE when the
    device does not sign.
    \return Other negative value from a component, the hash or the crypto
    callback.

    \param [in,out] key Composite key with a private key.
    \param [in] ctx Application context string. May be NULL if ctxSz is 0.
    \param [in] ctxSz Length of ctx, at most WC_COMPOSITE_MAX_CTX_SZ.
    \param [out] sig Buffer for the signature.
    \param [in,out] sigSz Size of sig on entry, signature length on return.
    \param [in] msg Message to sign.
    \param [in] msgSz Length of msg in bytes.
    \param [in] rng Initialized random number generator.

    _Example_
    \code
    See wc_CompositeKey_Init() for a complete example.
    \endcode

    \sa wc_CompositeKey_Verify
    \sa wc_CompositeKey_SignPreHash
    \sa wc_CompositeKey_GetSigLen
    \sa wc_CompositeKey_GetAsyncDev
*/
int wc_CompositeKey_Sign(wc_CompositeKey* key, const byte* ctx, byte ctxSz,
    byte* sig, word32* sigSz, const byte* msg, word32 msgSz, WC_RNG* rng);

/*!
    \ingroup COMPOSITE

    \brief Signs as wc_CompositeKey_Sign() does, taking PH(M) computed by
    wc_CompositeTypePreHash() in place of the message. Only available with
    WC_COMPOSITE_SIGN.

    \return As wc_CompositeKey_Sign().
    \return BAD_FUNC_ARG also if ph is NULL or phSz is not the digest size
    of the type's prehash.

    \param [in,out] key Composite key with a private key.
    \param [in] ctx Application context string. May be NULL if ctxSz is 0.
    \param [in] ctxSz Length of ctx.
    \param [out] sig Buffer for the signature.
    \param [in,out] sigSz Size of sig on entry, signature length on return.
    \param [in] ph PH(M) of the message.
    \param [in] phSz Length of ph in bytes.
    \param [in] rng Initialized random number generator.

    \sa wc_CompositeKey_Sign
    \sa wc_CompositeTypePreHash
    \sa wc_CompositeKey_VerifyPreHash
*/
int wc_CompositeKey_SignPreHash(wc_CompositeKey* key, const byte* ctx,
    byte ctxSz, byte* sig, word32* sigSz, const byte* ph, word32 phSz,
    WC_RNG* rng);

/*!
    \ingroup COMPOSITE

    \brief Imports a private key into a typed key: the 32-byte ML-DSA seed
    followed by the traditional private key (RSAPrivateKey or ECPrivateKey
    DER, or a raw EdDSA private key). The public key is derived from it.
    Any key material held before is discarded. Only available with
    WC_COMPOSITE_SIGN.

    \return 0 on success.
    \return BAD_FUNC_ARG if key or in is NULL, or key has no type.
    \return BUFFER_E if inSz does not fit the type.
    \return Other negative value if a component rejects its key, such as
    ASN_PARSE_E, ECC_CURVE_OID_E or WC_KEY_SIZE_E. The key is then empty
    and keeps its type.

    \param [in,out] key Typed composite key.
    \param [in] in Encoded private key.
    \param [in] inSz Length of in in bytes.

    \sa wc_CompositeKey_ExportPrivate
    \sa wc_CompositeKey_PrivateKeyDecode
*/
int wc_CompositeKey_ImportPrivate(wc_CompositeKey* key, const byte* in,
    word32 inSz);

/*!
    \ingroup COMPOSITE

    \brief Exports the private key in the format wc_CompositeKey_ImportPrivate()
    takes. Only available with WC_COMPOSITE_SIGN.

    \return 0 on success, with *outSz set to the length written.
    \return BAD_FUNC_ARG if key, out or outSz is NULL, or key has no type.
    \return MISSING_KEY if the key has no private key.
    \return BUFFER_E if *outSz is too small; *outSz is set to the size
    needed.
    \return Other negative value from a component. out is then zeroed.

    \param [in] key Composite key with a private key.
    \param [out] out Buffer for the private key.
    \param [in,out] outSz Size of out on entry, length written on return.

    \sa wc_CompositeKey_GetPrivLen
    \sa wc_CompositeKey_ImportPrivate
*/
int wc_CompositeKey_ExportPrivate(wc_CompositeKey* key, byte* out,
    word32* outSz);

/*!
    \ingroup COMPOSITE

    \brief Gets the length of the private key that
    wc_CompositeKey_ExportPrivate() writes. Only available with
    WC_COMPOSITE_SIGN.

    \return 0 on success.
    \return BAD_FUNC_ARG if key or len is NULL, or key has no type.
    \return MISSING_KEY if the key has no private key.
    \return Other negative value from a component.

    \param [in] key Composite key with a private key.
    \param [out] len Length of the encoded private key in bytes.

    \sa wc_CompositeKey_ExportPrivate
*/
int wc_CompositeKey_GetPrivLen(wc_CompositeKey* key, word32* len);

/*!
    \ingroup COMPOSITE

    \brief Checks that each component's private and public keys form a
    pair. An RSA component is checked only with WOLFSSL_RSA_KEY_CHECK.
    Only available with WC_COMPOSITE_SIGN.

    \return 0 on success.
    \return BAD_FUNC_ARG if key is NULL or has no type.
    \return MISSING_KEY if the key has no private key.
    \return NOT_COMPILED_IN if ML-DSA is built without its key check
    (WOLFSSL_MLDSA_CHECK_KEY).
    \return NO_VALID_DEVID with WOLF_CRYPTO_CB_ONLY_COMPOSITE when the
    device does not check the key.
    \return Other negative value from a component check or the crypto
    callback.

    \param [in] key Composite key with a private key.

    \sa wc_CompositeKey_CheckPubKey
*/
int wc_CompositeKey_CheckKey(wc_CompositeKey* key);

/*!
    \ingroup COMPOSITE

    \brief Verifies a composite signature over msg. *res is set to 1 only
    when both components verify; an error return also means the signature
    is rejected. WC_PENDING_E is handled as for wc_CompositeKey_Sign().
    Only available with WC_COMPOSITE_VERIFY.

    \return 0 when verification ran; *res holds the result.
    \return BAD_FUNC_ARG if key, sig or res is NULL, key has no type, or
    ctx is NULL with ctxSz > 0.
    \return MISSING_KEY if the key has no public key.
    \return SIG_VERIFY_E if sigSz cannot hold a signature of the type.
    \return BUFFER_E if an RSA signature is not the modulus length.
    \return MEMORY_E if allocating scratch memory fails.
    \return WC_PENDING_E or BUSY_E as for wc_CompositeKey_Sign().
    \return NO_VALID_DEVID with WOLF_CRYPTO_CB_ONLY_COMPOSITE when the
    device does not verify.
    \return Other negative value from a component, the hash or the crypto
    callback.

    \param [in,out] key Composite key with a public key.
    \param [in] sig Signature to verify.
    \param [in] sigSz Length of sig in bytes.
    \param [in] ctx Application context string. May be NULL if ctxSz is 0.
    \param [in] ctxSz Length of ctx.
    \param [in] msg Signed message.
    \param [in] msgSz Length of msg in bytes.
    \param [out] res 1 if the signature is valid, else 0.

    _Example_
    \code
    See wc_CompositeKey_Init() for a complete example.
    \endcode

    \sa wc_CompositeKey_Sign
    \sa wc_CompositeKey_VerifyPreHash
*/
int wc_CompositeKey_Verify(wc_CompositeKey* key, const byte* sig,
    word32 sigSz, const byte* ctx, byte ctxSz, const byte* msg, word32 msgSz,
    int* res);

/*!
    \ingroup COMPOSITE

    \brief Verifies as wc_CompositeKey_Verify() does, taking PH(M) computed
    by wc_CompositeTypePreHash() in place of the message. Only available
    with WC_COMPOSITE_VERIFY.

    \return As wc_CompositeKey_Verify().
    \return BAD_FUNC_ARG also if ph is NULL or phSz is not the digest size
    of the type's prehash.

    \param [in,out] key Composite key with a public key.
    \param [in] sig Signature to verify.
    \param [in] sigSz Length of sig in bytes.
    \param [in] ctx Application context string. May be NULL if ctxSz is 0.
    \param [in] ctxSz Length of ctx.
    \param [in] ph PH(M) of the message.
    \param [in] phSz Length of ph in bytes.
    \param [out] res 1 if the signature is valid, else 0.

    \sa wc_CompositeKey_Verify
    \sa wc_CompositeTypePreHash
*/
int wc_CompositeKey_VerifyPreHash(wc_CompositeKey* key, const byte* sig,
    word32 sigSz, const byte* ctx, byte ctxSz, const byte* ph, word32 phSz,
    int* res);

/*!
    \ingroup COMPOSITE

    \brief Imports a public key into a typed key: the raw ML-DSA public key
    followed by the traditional public key (RSAPublicKey DER, an X9.62
    ECDSA point, or a raw EdDSA public key). Any key material held before
    is discarded.

    This function, the decoders and wc_CompositeKey_CheckPubKey() also take
    a compressed ECDSA point when built with HAVE_COMP_KEY.
    wc_CompositeKey_ExportPublic() always writes the point uncompressed.

    \return 0 on success.
    \return BAD_FUNC_ARG if key or in is NULL, or key has no type.
    \return BUFFER_E if inSz does not fit the type.
    \return NOT_COMPILED_IN for a compressed ECDSA point without
    HAVE_COMP_KEY.
    \return Other negative value if a component rejects its key, such as
    ECC_BAD_ARG_E, ASN_PARSE_E or WC_KEY_SIZE_E. The key is then empty
    and keeps its type.

    \param [in,out] key Typed composite key.
    \param [in] in Encoded public key.
    \param [in] inSz Length of in in bytes.

    _Example_
    \code
    wc_CompositeKey key;
    byte pub[WC_COMPOSITE_MAX_PUB_SZ];
    word32 pubSz = sizeof(pub);
    int ret;

    // signer exports its public key
    ret = wc_CompositeKey_ExportPublic(&signer, pub, &pubSz);

    // verifier imports it into a key of the same type
    if (ret == 0)
        ret = wc_CompositeKey_Init(&key, NULL, INVALID_DEVID);
    if (ret == 0)
        ret = wc_CompositeKey_SetType(&key,
            wc_CompositeKey_GetType(&signer));
    if (ret == 0)
        ret = wc_CompositeKey_ImportPublic(&key, pub, pubSz);
    \endcode

    \sa wc_CompositeKey_ExportPublic
    \sa wc_CompositeKey_PublicKeyDecode
*/
int wc_CompositeKey_ImportPublic(wc_CompositeKey* key, const byte* in,
    word32 inSz);

/*!
    \ingroup COMPOSITE

    \brief Exports the public key in the format
    wc_CompositeKey_ImportPublic() takes.

    \return 0 on success, with *outSz set to the length written.
    \return BAD_FUNC_ARG if key, out or outSz is NULL, or key has no type.
    \return MISSING_KEY if the key has no public key.
    \return BUFFER_E if *outSz is too small; *outSz is set to the size
    needed.
    \return Other negative value from a component.

    \param [in] key Composite key with a public key.
    \param [out] out Buffer for the public key.
    \param [in,out] outSz Size of out on entry, length written on return.

    _Example_
    \code
    See wc_CompositeKey_ImportPublic() for an example.
    \endcode

    \sa wc_CompositeKey_GetPubLen
    \sa wc_CompositeKey_ImportPublic
*/
int wc_CompositeKey_ExportPublic(wc_CompositeKey* key, byte* out,
    word32* outSz);

/*!
    \ingroup COMPOSITE

    \brief Gets the length of the public key that
    wc_CompositeKey_ExportPublic() writes.

    \return 0 on success.
    \return BAD_FUNC_ARG if key or len is NULL, or key has no type.
    \return MISSING_KEY if the key has no public key.
    \return Other negative value from a component.

    \param [in] key Composite key with a public key.
    \param [out] len Length of the encoded public key in bytes.

    \sa wc_CompositeKey_ExportPublic
*/
int wc_CompositeKey_GetPubLen(wc_CompositeKey* key, word32* len);

/*!
    \ingroup COMPOSITE

    \brief Gets the largest signature length of the key's type. The key
    needs a type but no key material.

    \return 0 on success.
    \return BAD_FUNC_ARG if key or len is NULL, or key has no type.

    \param [in] key Typed composite key.
    \param [out] len Largest signature length in bytes.

    \sa wc_CompositeKey_Sign
    \sa wc_CompositeTypeGetInfo
*/
int wc_CompositeKey_GetSigLen(const wc_CompositeKey* key, word32* len);

/*!
    \ingroup COMPOSITE

    \brief Checks that pub is the public key held in key. A compressed
    ECDSA point is compared in compressed form.

    \return 0 if pub matches.
    \return PUBLIC_KEY_E if pub is not the key's public key.
    \return BAD_FUNC_ARG if key or pub is NULL, or key has no type.
    \return MISSING_KEY if the key has no public key.
    \return MEMORY_E if allocating a buffer fails.
    \return NOT_COMPILED_IN for a compressed ECDSA point without
    HAVE_COMP_KEY.

    \param [in] key Composite key with a public key.
    \param [in] pub Encoded public key, as wc_CompositeKey_ImportPublic()
    takes.
    \param [in] pubSz Length of pub in bytes.

    \sa wc_CompositeKey_ImportPublic
    \sa wc_CompositeKey_CheckKey
*/
int wc_CompositeKey_CheckPubKey(wc_CompositeKey* key, const byte* pub,
    word32 pubSz);

/*!
    \ingroup COMPOSITE

    \brief Decodes a SubjectPublicKeyInfo into a composite key.

    The decoders type a key with no type from the OID and reject the OID of
    another type. They stop at the end of the structure, so trailing data
    is left for the caller. On failure the key is empty and typed as
    before.

    \return 0 on success, with *inOutIdx moved past the structure.
    \return BAD_FUNC_ARG if key, input or inOutIdx is NULL, or *inOutIdx is
    greater than inSz.
    \return ASN_PARSE_E for malformed input or an OID that is not a
    compiled composite type or not the key's type.
    \return ASN_PARSE_E or PUBLIC_KEY_E for an invalid public key, as the
    component's import reports it.
    \return NOT_COMPILED_IN for a compressed ECDSA point without
    HAVE_COMP_KEY.
    \return Other negative value for a runtime error such as MEMORY_E.

    \param [in,out] key Initialized composite key, typed or not.
    \param [in] input DER buffer.
    \param [in] inSz Length of input in bytes.
    \param [in,out] inOutIdx Index into input where the structure starts.

    _Example_
    \code
    wc_CompositeKey key;
    word32 idx = 0;
    int ret;

    ret = wc_CompositeKey_Init(&key, NULL, INVALID_DEVID);
    if (ret == 0)
        ret = wc_CompositeKey_PublicKeyDecode(&key, der, derSz, &idx);
    if (ret == 0) {
        // wc_CompositeKey_GetType(&key) gives the type from the OID
    }
    wc_CompositeKey_Free(&key);
    \endcode

    \sa wc_CompositeKey_PublicKeyToDer
    \sa wc_CompositeKey_PrivateKeyDecode
*/
int wc_CompositeKey_PublicKeyDecode(wc_CompositeKey* key, const byte* input,
    word32 inSz, word32* inOutIdx);

/*!
    \ingroup COMPOSITE

    \brief Encodes the public key as a SubjectPublicKeyInfo, or with
    withAlg 0 as the bare public key of wc_CompositeKey_ExportPublic().
    Pass NULL for output to get the size.

    \return Size of the encoding in bytes on success.
    \return BAD_FUNC_ARG if key is NULL or has no type.
    \return MISSING_KEY if the key has no public key.
    \return BUFFER_E if inLen is too small.
    \return MEMORY_E if allocating a buffer fails.

    \param [in] key Composite key with a public key.
    \param [out] output Buffer for the encoding, or NULL.
    \param [in] inLen Size of output in bytes.
    \param [in] withAlg 1 to include the AlgorithmIdentifier, 0 to leave it
    out.

    \sa wc_CompositeKey_PublicKeyDecode
*/
int wc_CompositeKey_PublicKeyToDer(wc_CompositeKey* key, byte* output,
    word32 inLen, int withAlg);

/*!
    \ingroup COMPOSITE

    \brief Decodes a PKCS #8 OneAsymmetricKey into a composite key, as
    wc_CompositeKey_PublicKeyDecode() describes for decoders. A v2
    publicKey must match the decoded key. A typed key also takes the rest
    of the input as the bare private key of wc_CompositeKey_ImportPrivate(),
    as a decrypted PKCS #8 key is held. Only available with
    WC_COMPOSITE_SIGN.

    \return 0 on success, with *inOutIdx moved past the key.
    \return BAD_FUNC_ARG if key, input or inOutIdx is NULL, or *inOutIdx is
    greater than inSz.
    \return ASN_PARSE_E for malformed input or an OID that is not a
    compiled composite type or not the key's type.
    \return PUBLIC_KEY_E if a v2 publicKey does not match the private key.
    \return NOT_COMPILED_IN if this build cannot import a component's
    private key, such as RSA built public only.
    \return Other negative value for a runtime error such as MEMORY_E.

    \param [in,out] key Initialized composite key, typed or not.
    \param [in] input DER buffer.
    \param [in] inSz Length of input in bytes.
    \param [in,out] inOutIdx Index into input where the key starts.

    \sa wc_CompositeKey_PublicKeyDecode
    \sa wc_CompositeKey_PrivateKeyToDer
*/
int wc_CompositeKey_PrivateKeyDecode(wc_CompositeKey* key, const byte* input,
    word32 inSz, word32* inOutIdx);

/*!
    \ingroup COMPOSITE

    \brief Encodes the private key as a PKCS #8 OneAsymmetricKey without a
    publicKey. Pass NULL for output to get the size. Only available with
    WC_COMPOSITE_SIGN and HAVE_PKCS8.

    \return Size of the encoding in bytes on success.
    \return BAD_FUNC_ARG if key is NULL or has no type.
    \return MISSING_KEY if the key has no private key.
    \return BUFFER_E if inLen is too small.
    \return MEMORY_E if allocating a buffer fails.
    \return Other negative value from encoding the key.

    \param [in] key Composite key with a private key.
    \param [out] output Buffer for the encoding, or NULL.
    \param [in] inLen Size of output in bytes.

    \sa wc_CompositeKey_PrivateKeyDecode
*/
int wc_CompositeKey_PrivateKeyToDer(wc_CompositeKey* key, byte* output,
    word32 inLen);

/*!
    \ingroup COMPOSITE

    \brief Returns the name of a composite type: its RFC 10073 label
    without the "COMPSIG-" prefix, for example "MLDSA65-ECDSA-P256-SHA512".

    \return Pointer to a static NUL-terminated string.
    \return NULL if type is not compiled in.

    \param [in] type One of enum wc_CompositeType.

    \sa wc_CompositeTypeFromName
    \sa wc_CompositeTypeNext
*/
const char* wc_CompositeTypeToName(int type);

/*!
    \ingroup COMPOSITE

    \brief Returns the composite type with the name that
    wc_CompositeTypeToName() gives. The match is case sensitive.

    \return The enum wc_CompositeType value.
    \return WC_COMPOSITE_NONE if name is NULL or no compiled type has it.

    \param [in] name NUL-terminated type name.

    \sa wc_CompositeTypeToName
*/
int wc_CompositeTypeFromName(const char* name);

/*!
    \ingroup COMPOSITE

    \brief Returns the next compiled composite type after type. Start from
    WC_COMPOSITE_NONE; WC_COMPOSITE_NONE is returned after the last one.

    \return The next compiled enum wc_CompositeType value.
    \return WC_COMPOSITE_NONE after the last compiled type, or if type is
    not compiled in.

    \param [in] type WC_COMPOSITE_NONE or a compiled type.

    _Example_
    \code
    int type = WC_COMPOSITE_NONE;

    while ((type = wc_CompositeTypeNext(type)) != WC_COMPOSITE_NONE) {
        printf("%d %s\n", type, wc_CompositeTypeToName(type));
    }
    \endcode

    \sa wc_CompositeTypeToName
    \sa wc_CompositeTypeGetInfo
*/
int wc_CompositeTypeNext(int type);

/*!
    \ingroup COMPOSITE

    \brief Fills info with the components, prehash and sizes of a composite
    type.

    \return 0 on success.
    \return BAD_FUNC_ARG if type is not compiled in or info is NULL.

    \param [in] type One of enum wc_CompositeType.
    \param [out] info Component algorithms (enum wc_CompositeAlgo), their
    parameters, the prehash type, the largest signature length and the key
    sizes.

    \sa wc_CompositeTypeNext
    \sa wc_CompositeKey_GetSigLen
*/
int wc_CompositeTypeGetInfo(int type, wc_CompositeInfo* info);

/*!
    \ingroup COMPOSITE

    \brief Computes PH(M) of a composite type, as wc_CompositeKey_Sign()
    and wc_CompositeKey_Verify() compute it, for use with the PreHash
    forms.

    \return 0 on success.
    \return BAD_FUNC_ARG if type is not compiled in, ph or phSz is NULL, or
    msg is NULL with msgSz > 0.
    \return BUFFER_E if *phSz is less than the digest size. *phSz is set to
    the digest size.
    \return Other negative value from the hash.

    \param [in] type One of enum wc_CompositeType.
    \param [in] msg Message to hash. May be NULL if msgSz is 0.
    \param [in] msgSz Length of msg in bytes.
    \param [out] ph Buffer for the digest.
    \param [in,out] phSz Size of ph on entry, digest size on return.
    \param [in] heap Heap hint for the hash. May be NULL.
    \param [in] devId Device identifier for the hash.

    \sa wc_CompositeKey_SignPreHash
    \sa wc_CompositeKey_VerifyPreHash
*/
int wc_CompositeTypePreHash(int type, const byte* msg, word32 msgSz,
    byte* ph, word32* phSz, void* heap, int devId);

/*!
    \ingroup COMPOSITE

    \brief Returns the composite type of an OID sum. OID sums are the
    Key_Sum values, the same for a key and a signature, and change with
    WOLFSSL_OLD_OID_SUM.

    \return The enum wc_CompositeType value.
    \return WC_COMPOSITE_NONE if no compiled type has oidSum.

    \param [in] oidSum OID sum of a composite key or signature algorithm.

    \sa wc_CompositeTypeToOid
*/
int wc_CompositeTypeFromOid(word32 oidSum);

/*!
    \ingroup COMPOSITE

    \brief Returns the OID sum of a composite type, as described for
    wc_CompositeTypeFromOid().

    \return The OID sum.
    \return 0 if type is not compiled in.

    \param [in] type One of enum wc_CompositeType.

    \sa wc_CompositeTypeFromOid
    \sa wc_SignCert_ex
*/
word32 wc_CompositeTypeToOid(int type);
