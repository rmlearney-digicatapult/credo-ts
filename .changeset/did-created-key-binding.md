---
'@credo-ts/core': minor
'@credo-ts/didcomm': patch
'@credo-ts/webvh': patch
---

The KMS key of a verification method of a created DID is found by its absolute id instead of by suffix, so a stored `keys/1` no longer binds a method `subkeys/1`, and a short form did:peer:4 binds the keys of its long form record. `resolveVerificationMethodFromCreatedDidRecord` checks the DID URL as dereferencing does, so `?versionId=1#key-1` throws instead of signing with the current key.

Breaking changes:

- `getDidDocumentKeyForVerificationMethod` takes the DID document first, and `getKmsKeyIdForVerifiacationMethod` is removed.
