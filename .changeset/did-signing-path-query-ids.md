---
'@credo-ts/core': patch
---

VCDM 2.0 JWT and SD-JWT credentials and presentations can be signed with a verification method id that uses a path or query, such as `did:example:123/keys/1`. A JWT token status list signed with such a `did` signer now gets the full DID URL as `kid` instead of `#undefined`.
