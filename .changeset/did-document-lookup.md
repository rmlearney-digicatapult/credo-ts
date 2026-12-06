---
'@credo-ts/core': minor
---

`DidDocument` lookups now find verification methods embedded in a relationship such as `assertionMethod`, resolve relative ids such as `#key-1`, `?key=1` and `keys/1` against the document id, and compare whole ids, so an id that only starts like another no longer matches. Two different definitions of one id, or two services with one id, now throw.

Breaking changes:

- `DidDocument.getVerificationMethod(id, allowedPurposes?)` replaces `dereferenceKey` and `dereferenceVerificationMethod`. Use `DidsApi.dereferenceVerificationMethod` for a DID URL of another DID.
