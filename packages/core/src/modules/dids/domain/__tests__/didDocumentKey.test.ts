import { JsonTransformer } from '../../../../utils'
import { DidDocument } from '../DidDocument'
import { getDidDocumentKeyForVerificationMethod } from '../didDocumentKey'

describe('getDidDocumentKeyForVerificationMethod', () => {
  const did = 'did:example:123'
  const method = (id: string) => ({ id, type: 'Multikey', controller: did, publicKeyMultibase: 'z6Mk' })
  const didDocument = JsonTransformer.fromJSON(
    {
      id: did,
      verificationMethod: [method('keys/1'), method('subkeys/1'), method('#key-1'), method('did:example:9#key-1')],
    },
    DidDocument
  )
  const [keys, subkeys, key, otherDid] = didDocument.verificationMethod ?? []

  it.each([
    [
      [
        { didDocumentRelativeKeyId: 'keys/1', kmsKeyId: 'keys' },
        { didDocumentRelativeKeyId: 'subkeys/1', kmsKeyId: 'subkeys' },
      ],
    ],
    [
      [
        { didDocumentRelativeKeyId: 'subkeys/1', kmsKeyId: 'subkeys' },
        { didDocumentRelativeKeyId: 'keys/1', kmsKeyId: 'keys' },
      ],
    ],
  ])('binds keys/1 and subkeys/1 each to their own method, in either order', (storedKeys) => {
    expect(getDidDocumentKeyForVerificationMethod(didDocument, keys, storedKeys)?.kmsKeyId).toBe('keys')
    expect(getDidDocumentKeyForVerificationMethod(didDocument, subkeys, storedKeys)?.kmsKeyId).toBe('subkeys')
  })

  it('does not bind a method of another did listed in the document', () => {
    const storedKeys = [{ didDocumentRelativeKeyId: '#key-1', kmsKeyId: 'key' }]

    expect(getDidDocumentKeyForVerificationMethod(didDocument, key, storedKeys)?.kmsKeyId).toBe('key')
    expect(getDidDocumentKeyForVerificationMethod(didDocument, otherDid, storedKeys)).toBeUndefined()
  })
})
