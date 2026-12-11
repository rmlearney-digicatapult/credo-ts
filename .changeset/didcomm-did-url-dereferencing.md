---
'@credo-ts/didcomm': minor
---

DIDComm looks up keys and services by dereferencing. A key id from a peer only names a key, so a path or query in it cannot select another version of the document or skip the cache, and a `skid` with a query id is now resolved. Two services with the id a DID URL names now throw. The KMS key of a verification method of our own DIDs is found by its absolute id instead of by suffix. A `didDocumentRelativeKeyId` or service id without `#`, such as `key-1`, is resolved as a relative DID URL, as DID Core describes, so it names `did/key-1`. The old suffix match also found `did#key-1` for it, which it no longer does, so write a fragment as `#key-1`. DIDComm still splits key ids at `#` in places, so peers whose verification method ids use a path or query are not supported yet.

Breaking changes:

- `DidCommDocumentService.getCreatedPeerDidStrings` and `resolveCreatedDidDocumentWithKeysByDid` are removed, and its constructor no longer takes a `DidRepository`.
