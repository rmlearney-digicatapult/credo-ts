---
'@credo-ts/core': patch
'@credo-ts/openid4vc': patch
---

Core and OpenID4VC use `DidsApi.dereferenceVerificationMethod` wherever they resolved a DID document only to look up a key, so a key id with a path or query is found, and a key id with `versionId` or `versionTime` fails as dereferencing does not support it.
