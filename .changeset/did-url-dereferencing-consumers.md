---
'@credo-ts/core': patch
'@credo-ts/didcomm': minor
'@credo-ts/openid4vc': patch
---

Credo now uses `DidsApi.dereferenceVerificationMethod` in core, DIDComm and OpenID4VC wherever it resolved a DID document only to look up a key, so a key id with a path or query is found there, and a key id with a `versionId` or `versionTime` fails as dereferencing does not support it. A key id from a peer only names a key: its DID is resolved, so a query or path in it cannot select another version of the document or skip the cache. DIDComm still reads the DID of a key id by splitting it at `#` in places, so DIDComm with a peer whose verification method ids use a path or query, such as `keys/1`, is not supported yet.

In `@credo-ts/didcomm`:

- `DidCommDocumentService.resolveServicesFromDid` and `getSupportedDidCommVersionsFromDidDoc` now throw when the DID document has two services with the id a DID URL names.
- The KMS key of a verification method of our own DIDs is found by its absolute id, as in core, instead of by the end of its id. Key ids DIDComm builds from a verification method use core's `toAbsoluteDidUrl`, which handles a path or query id as RFC 3986 describes, instead of DIDComm's helper of the same name, which made every relative id a fragment and is removed.
- A `skid` that names a key with a query instead of a fragment is resolved; before, only a fragment or a bare DID was.
- `DidCommDocumentService.getCreatedPeerDidStrings` and `resolveCreatedDidDocumentWithKeysByDid`, which nothing used, are removed, and its constructor no longer takes a `DidRepository`.

Signing changed:

- Signing VCDM 2.0 JWT and SD-JWT credentials and presentations now also works with verification method ids that use a path or query instead of a fragment, such as `did:example:123/keys/1`.
- A JWT token status list signed with a `did` signer whose verification method id has no fragment was signed with `kid: "#undefined"`. The `kid` is now the full DID URL in that case. A DID URL that is the DID plus a fragment still gets the relative `#fragment` as before.
