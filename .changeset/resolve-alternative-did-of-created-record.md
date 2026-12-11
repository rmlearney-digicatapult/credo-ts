---
'@credo-ts/core': patch
---

Resolving an alternative DID of a created DID, such as the did:web form of a did:webvh, uses the method's resolver instead of the record's stored document, which belongs to the record's own DID and failed with `invalidDidDocument`. Updating or deactivating a DID now also removes the cached documents of the other forms of the created DID, so the did:web form of an updated did:webvh resolves to the updated document straight away, instead of to the old one.
