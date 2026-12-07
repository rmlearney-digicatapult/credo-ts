---
'@credo-ts/core': patch
---

Resolving an alternative DID of a created DID, such as the did:web form of a did:webvh, uses the method's resolver instead of the record's stored document, which belongs to the record's own DID and failed with `invalidDidDocument`.
