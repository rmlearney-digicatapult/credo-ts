import type { DidDocumentKey } from '../DidsApiOptions'
import type { DidDocument } from './DidDocument'
import { toAbsoluteDidUrl } from './parse'
import type { VerificationMethod } from './verificationMethod'

/**
 * The stored key of a verification method of `didDocument`. Both ids are resolved against the document id and compared
 * whole, so `#key-1` binds neither `#other-key-1` nor a method of another did listed in the document.
 */
export function getDidDocumentKeyForVerificationMethod(
  didDocument: DidDocument,
  verificationMethod: VerificationMethod,
  keys?: DidDocumentKey[]
) {
  const verificationMethodId = toAbsoluteDidUrl(didDocument.id, verificationMethod.id)
  return keys?.find(
    ({ didDocumentRelativeKeyId }) =>
      toAbsoluteDidUrl(didDocument.id, didDocumentRelativeKeyId) === verificationMethodId
  )
}
