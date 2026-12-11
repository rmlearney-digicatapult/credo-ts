---
'@credo-ts/core': patch
---

VCDM 2.0 JWT and SD-JWT credentials and presentations can be signed with a verification method id that uses a path or query, such as `did:example:123/keys/1`. A JWT token status list signed with such a `did` signer now gets the full DID URL as `kid` instead of `#undefined`. Updating a JWT token status list takes the `kid` or `x5c`, and for a `did` signer the `iss`, from the signer instead of from the previous token, so a list with `kid: "#undefined"` gets the right `kid` on its next update.
