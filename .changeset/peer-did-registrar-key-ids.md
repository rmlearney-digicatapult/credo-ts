---
'@credo-ts/core': minor
---

Creating a did:peer with `keys` from the application now fails when a `didDocumentRelativeKeyId` does not name a verification method in the did document, as `DidsApi.import` already checks. Before, the DID was stored and its KMS key was not found when it was used.
