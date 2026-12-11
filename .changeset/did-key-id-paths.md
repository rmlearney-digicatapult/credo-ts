---
'@credo-ts/core': minor
'@credo-ts/didcomm': patch
'@credo-ts/openid4vc': patch
---

JWTs signed with a DID name their key the same way everywhere, following `jwsSignerFromHeader` and `jwsHeaderFromSigner` of `@owf/jose`.

- SD-JWT VCs and JWT token status lists are written with the absolute DID URL of the signing key as `kid`, as W3C JWT credentials and OpenID4VC already were, instead of a relative `#fragment`.
- When reading a JWT, `kid` must be a DID URL of the `iss` DID, or a `#fragment` of it. This applies to SD-JWT VCs, token status lists and W3C VCDM 2.0 JWT and SD-JWT credentials and presentations. VC-JOSE-COSE requires a `kid` when the key is a DID URL, so a VCDM 2.0 JWT without `kid` is no longer verified by the only key of its `iss`.
- VCDM 1.1 JWT credentials and presentations may leave out `kid`, as did-jwt does, and are still verified by the only key of their `iss` for the `alg`.
- An SD-JWT VC or token status list whose `kid` does not name a key of its `iss` now fails with a `CredoError` rather than an `SdJwtVcError`.
- SD-JWT VC holder and issuer keys, the `cnf.kid` of a received SD-JWT VC, DIDComm signed attachments and the DCQL `cnf.kid` of a W3C VCDM 2.0 SD-JWT credential accept a key id with a path or query, such as `did:example:123/keys/1`. Dereferencing checks that it names a key. Credo 0.7 and earlier require a `#` in a holder `cnf.kid`, so they cannot verify a credential bound to a holder key named by a path or query.
- An OpenID4VP authorization request signed with a DID takes its `client_id` from the DID of the signing key's DID URL.
