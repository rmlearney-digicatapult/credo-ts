---
'@credo-ts/didcomm': minor
---

DIDComm v2 parses a `kid`, `skid` or forward `next` as a DID URL instead of splitting it at `#`, so peers whose verification method ids have a path or query, such as `did:example:123/keys/1`, are supported. A recipient `kid` that is a malformed `did:key` is skipped, so it no longer stops the search for our key among the other recipients. A `skid` that is a bare DID is rejected, as it names no key; before, it took the only `keyAgreement` key of the document. Packing rejects a recipient `kid` that is not a DID URL. A `from` that is a DID URL without a fragment, which DIDComm v2.1 allows, is now matched against the `skid` or the signer by its DID, and the message names the sender by that DID. A `from` with a fragment is still rejected. Our own keys are named on the wire by the DID URL of their verification method or by their did:key, never by their KMS key id, even when that looks like a DID URL.

DIDComm v2 normalises the DIDs of an incoming message once, at the envelope, to the form of their stored record, so the rest of the agent compares them directly: a did:peer:4 that a message names by its short form becomes its long form internally. This now also covers the `from` of a signed message, and the `iss` and `sub` of a `from_prior` that `DidCommDidRotateV2Service.verifyFromPrior` returns. The authenticated sender, and our DID in `to`, already were. Messages on the wire are unchanged and keep the forms the peers use.

Breaking changes:

- `DidCommV2KeyResolver.resolveSender` and `resolveSenderKey` are removed. Dereference the `skid` with `DidsApi.dereferenceVerificationMethod` instead.
- `DidCommV2KeyResolver.resolveDidDocument` is removed. Use `DidsApi.resolveDidDocument`.
