---
'@credo-ts/core': minor
---

Add DID URL dereferencing to the DIDs module, following DID Core 1.0 (https://www.w3.org/TR/did-1.0/#did-url-dereferencing).

- `DidsApi.dereference(didUrl)` returns the verification method or service that the DID document lists under the id the DID URL names, written with a fragment, path or query. Resolving DID documents is unchanged: use `resolve` as before. A bare DID dereferences to its document only because DID Core defines it that way. Errors such as `invalidDidUrl` and `notFound` are returned in `dereferencingMetadata`.
- `DidsApi.dereferenceVerificationMethod(didUrl, { allowedPurposes })` returns the verification method and its DID document, and throws a `DidDereferencingError` when either cannot be found. Its `code` is `invalidDidUrl`, `notFound`, `featureNotSupported`, `invalidDidDocument` or the error of the DID resolution, so callers can tell a DID that does not resolve from a method that is not in its document. `resolveVerificationMethodFromCreatedDidRecord` throws it for a DID URL it cannot dereference.
- Both are also on `DidResolverService`, which takes the agent context first.
- `dereferenceVerificationMethod` and `resolveVerificationMethodFromCreatedDidRecord` also return `verificationMethodId`, the absolute id of the verification method, as the document may write it relative (`#key-1`, `keys/1`).
- `toAbsoluteDidUrl(did, reference)` turns a reference relative to a DID document into an absolute DID URL, as RFC 3986 describes: `#key-1`, `?key=1` and `keys/1` against `did:example:123` give `did:example:123#key-1`, `did:example:123?key=1` and `did:example:123/keys/1`, and an absolute DID URL stays as written. It does no resolution.

Looking up an id in a DID document changed:

- `DidDocument.getVerificationMethod(id, allowedPurposes?)` replaces `DidDocument.dereferenceKey` and `DidDocument.dereferenceVerificationMethod`, which are removed. A document only looks in itself, so its lookups are named `find…` and `get…`; resolving and dereferencing a DID URL stay on `DidsApi`. When the id names another DID that the document does not list, the error says so and points to `DidsApi.dereferenceVerificationMethod`.

- Verification methods embedded in a relationship such as `assertionMethod` are now found, also when referenced by id. Before, `eddsa-jcs-2022` could not sign or verify with a method embedded only in `assertionMethod`.
- Relative ids such as `#key-1`, `?key=1` and `keys/1` are resolved against the DID as RFC 3986 describes, and compared as whole strings. An id that only starts like another no longer matches.
- Two definitions of one id with different content now throw on lookup, also when one is a verification method and the other a service. Two services with the same id always throw, as DID Core requires.

Resolution and dereferencing changed:

- `resolve` with a DID URL that has a path or query no longer reads from or writes to the cache, or answers from a local DID record, since the path or query can select another version of the document.
- The DID Core parameters `versionId`, `versionTime`, `service`, `relativeRef` and `hl` are not supported by dereferencing yet and return `featureNotSupported`: selecting a version, building a service endpoint URL and checking a hashlink are left for later. Resources that only a DID method knows, such as a path it serves, are not found yet.
- By default a DID URL only names a resource: only its DID is resolved, with the usual cache, and the whole DID URL is looked up as an id in that document, so `did:example:123/keys/1` and `did:example:123?key=1` find methods with those ids. A path or query never reaches the resolver, so a DID URL from a peer cannot select an older document, with keys rotated out since, or skip the cache.
- `allowDocumentSelection: true` lets the path and query select the document, following the two steps of DID Core: the DID URL is passed to the resolver, and the resource is looked up in the document it returns. The whole DID URL is looked up first, as an id in the document can have a path or query. Otherwise, without a path, the fragment is looked up: `did:example:123?versionNumber=2#key-1` gives `#key-1` of the document the resolver returned for that query. A fragment after a path returns `featureNotSupported`, as its meaning depends on the resource at that path. Only set it when the caller trusts the DID URL to choose a document.

DIDs this agent created:

- `DidsApi.resolveVerificationMethodFromCreatedDidRecord(didUrl, allowedPurposes)` checks the DID URL as dereferencing does, so `did:example:123?versionId=1#key-1` throws `featureNotSupported` instead of signing with the current key, and a path or query only names a resource. It also returns the DID document.
- `getDidDocumentKeyForVerificationMethod(didDocument, verificationMethod, keys)` now takes the DID document first and compares the absolute ids of the verification method and the stored key, instead of checking that one ends with the other. A stored `keys/1` no longer binds a method `subkeys/1`, and `#key-1` no longer binds a method of another DID listed in the document. A short form did:peer:4 binds the keys stored on the record of its long form. `getKmsKeyIdForVerifiacationMethod` is removed.
- Data integrity signing binds its KMS key the same way, so a verification method with a path or query id finds its key.
