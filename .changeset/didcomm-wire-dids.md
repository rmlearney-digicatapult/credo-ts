---
'@credo-ts/didcomm': minor
---

DIDComm v2 parses a `kid`, `skid` or forward `next` as a DID URL instead of splitting it at `#`, so peers whose verification method ids have a path or query, such as `did:example:123/keys/1`, are supported. A recipient `kid` that is a malformed `did:key` is skipped, so it no longer stops the search for our key among the other recipients. A `skid` that is a bare DID is rejected, as it names no key; before, it took the only `keyAgreement` key of the document. Packing rejects a recipient `kid` that is not a DID URL. Our own keys are named on the wire by the DID URL of their verification method or by their did:key, never by their KMS key id, even when that looks like a DID URL.

The `from` of a signed message, and the `iss` and `sub` of a `from_prior` that `DidCommDidRotateV2Service.verifyFromPrior` returns, now name a did:peer:4 by the form of its stored record, the long form, also when the message uses the short form. The authenticated sender of an encrypted message already did. Every DID in the `to` of an encrypted message now does too; before, only the DID the message was encrypted to was converted.

Breaking changes:

- `DidCommV2KeyResolver.resolveSender` and `resolveSenderKey` are removed. Dereference the `skid` with `DidsApi.dereferenceVerificationMethod` instead.
- `DidCommV2KeyResolver.resolveDidDocument` is removed. Use `DidsApi.resolveDidDocument` and `getLongFormDidPeer4`.
