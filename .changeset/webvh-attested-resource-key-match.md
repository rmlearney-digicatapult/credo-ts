---
'@credo-ts/webvh': patch
---

Signing an attested resource prefers the verification method the agent holds the key for by comparing absolute ids, instead of by suffix, so a method whose id only ends like a key id of the DID record is no longer taken for it. The returned verification method is an absolute DID URL also when its id is a relative path.
