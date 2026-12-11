import type { AgentContext } from '../../agent'
import { CredoError } from '../../error'
import { type DidPurpose, DidsApi, type VerificationMethod } from '../dids'
import type { SingleValidationResult } from './models/W3cVerifyResult'

export interface ResolvedSigner {
  verificationMethod: VerificationMethod

  /** The DID of the DID document that lists and controls `verificationMethod` */
  signer: string
}

/**
 * Resolves the verification method of a signature and the DID that signed with it, following
 * Controlled Identifiers 1.0 §3.3 ("Retrieve Verification Method"). The verification method must be
 * listed under `purpose` in the DID document of its own DID, and be controlled by that DID.
 *
 * @param purpose omit when the proof purpose is already validated
 */
export async function resolveSigner(
  agentContext: AgentContext,
  verificationMethodId: string,
  purpose?: DidPurpose[]
): Promise<ResolvedSigner> {
  const { verificationMethod, didDocument } = await agentContext.dependencyManager
    .resolve(DidsApi)
    .dereferenceVerificationMethod(verificationMethodId, { allowedPurposes: purpose })
  assertControlledByDid(verificationMethod, didDocument.id)

  return { verificationMethod, signer: didDocument.id }
}

/**
 * Validates that the `issuer` of a credential or the `holder` of a presentation is the signer. A
 * missing `holder` makes no claim, so it passes.
 */
export function validateSignerIsExpectedParty(
  { verificationMethod, signer }: ResolvedSigner,
  expectedSigner: string | null | undefined,
  role: 'issuer' | 'holder'
): SingleValidationResult {
  if (!expectedSigner || signer === expectedSigner) return { isValid: true }

  const description =
    role === 'issuer'
      ? `Credential is signed using verification method ${verificationMethod.id}, while the issuer of the credential is '${expectedSigner}'`
      : `Presentation is signed using verification method ${verificationMethod.id}, while the holder of the presentation is '${expectedSigner}'`

  return { isValid: false, error: new CredoError(description) }
}

/**
 * A DID document can name any controller for its keys, so only the DID of the document that lists
 * the verification method is accepted.
 */
export function assertControlledByDid(verificationMethod: { id: string; controller?: unknown }, did: string) {
  if (verificationMethod.controller !== did) {
    throw new CredoError(
      `Verification method '${verificationMethod.id}' is controlled by '${verificationMethod.controller}', not by the DID document '${did}' it is listed in`
    )
  }
}
