import {
  AgentContext,
  DidKey,
  DidResolverService,
  getDidDocumentKeyForVerificationMethod,
  getPublicJwkFromVerificationMethod,
  injectable,
  isShortFormDidPeer4,
  Kms,
  type ParsedDid,
  RecordNotFoundError,
  tryParseDid,
} from '@credo-ts/core'
import { getResolvedDidcommServiceWithSigningKeyId, toKeyAgreement } from '../modules/connections/services/helpers'
import { DidCommOutOfBandRole } from '../modules/oob/domain/DidCommOutOfBandRole'
import { DidCommOutOfBandRepository } from '../modules/oob/repository/DidCommOutOfBandRepository'
import { DidCommOutOfBandRecordMetadataKeys } from '../modules/oob/repository/outOfBandRecordMetadataTypes'
import { DidCommMediatorRoutingRepository } from '../modules/routing/repository'
import { DidCommDocumentService } from '../services/DidCommDocumentService'
import { recordFormDid } from '../util/recordForm'
import type { DidCommV2EncryptedMessage, DidCommV2KeyAgreementJwk } from './types'

type ResolvedRecipientKey = {
  recipientKey: DidCommV2KeyAgreementJwk & { keyId: string }
  matchedKid: string
  /** Our DID in the form of its record, when the kid names it in the other did:peer:4 form */
  recipientDid?: string
}

function toKeyAgreementWithKeyId(
  jwk: Kms.PublicJwk,
  keyId: string,
  kmsBackend?: string
): DidCommV2KeyAgreementJwk & { keyId: string } {
  const ka = toKeyAgreement(jwk)
  ka.keyId = keyId
  ka.kmsBackend = kmsBackend
  return ka as DidCommV2KeyAgreementJwk & { keyId: string }
}

@injectable()
export class DidCommV2KeyResolver {
  public constructor(private didResolverService: DidResolverService) {}

  /**
   * Resolve our recipient key from a DIDComm v2 encrypted message.
   *
   * Resolution strategy (in order):
   * 1. **Created DID lookup** — kid is a DID URL; look up our DID record and find the
   *    keyAgreement VM's kmsKeyId.
   * 2. **Mediator routing key** — kid is a did:key or did:peer key for an X25519 mediator routing key.
   * 3. **Reverse did:key lookup** — did:key kid that maps to a VM on a Created DID.
   * 4. **Out-of-band key** — did:key kid whose key an out-of-band record holds, found by its fingerprint.
   */
  public async resolveRecipientKey(
    agentContext: AgentContext,
    encrypted: DidCommV2EncryptedMessage
  ): Promise<ResolvedRecipientKey | null> {
    const recipients = encrypted.recipients ?? []

    for (const recipient of recipients) {
      const kid = recipient.header?.kid
      const parsedKid = kid ? tryParseDid(kid) : null
      if (!kid || !parsedKid) continue

      // A kid of another recipient can be malformed, which must not stop the search for ours
      let didKeyPublicJwk: Kms.PublicJwk | undefined
      if (parsedKid.method === 'key') {
        try {
          didKeyPublicJwk = DidKey.fromDid(parsedKid.did).publicJwk
        } catch {
          continue
        }
      }

      const result =
        (await this.resolveFromCreatedDid(agentContext, kid, parsedKid)) ??
        (await this.resolveFromMediatorRouting(agentContext, kid, parsedKid, didKeyPublicJwk)) ??
        (didKeyPublicJwk &&
          ((await this.resolveFromReverseLookup(agentContext, kid, didKeyPublicJwk)) ??
            (await this.resolveFromOutOfBand(agentContext, kid, didKeyPublicJwk))))
      if (result) return result
    }

    return null
  }

  /**
   * The DID in the form of its stored record: the long form, when `did` is the short form of a did:peer:4
   * that the agent holds.
   */
  public async toRecordFormDid(agentContext: AgentContext, did: string): Promise<string> {
    // Only a short form has another record form, and resolving any other DID could reach the network
    if (!isShortFormDidPeer4(did)) return did

    try {
      return recordFormDid(await this.didResolverService.resolveDidDocument(agentContext, did), did)
    } catch {
      return did
    }
  }

  // ── Private resolution paths ──────────────────────────────────────────

  /**
   * Path 1: kid is a DID URL pointing to a keyAgreement VM on one of our Created DIDs.
   */
  private async resolveFromCreatedDid(
    agentContext: AgentContext,
    kid: string,
    parsedKid: ParsedDid
  ): Promise<ResolvedRecipientKey | null> {
    try {
      // A bare did:key names its only key by its method specific id
      const didUrl = parsedKid.did === kid ? `${kid}#${parsedKid.id}` : kid
      const { didDocument, publicJwk } = await this.didResolverService.resolveVerificationMethodFromCreatedDidRecord(
        agentContext,
        didUrl,
        ['keyAgreement']
      )
      return {
        recipientKey: toKeyAgreementWithKeyId(publicJwk, publicJwk.keyId, publicJwk.kmsBackend),
        matchedKid: kid,
        // The rest of the agent names a did:peer:4 by its long form, also when the kid has the short form
        recipientDid: recordFormDid(didDocument, parsedKid.did),
      }
    } catch {
      return null
    }
  }

  /**
   * Path 2: kid for a mediator routing key, as a did:key or a did:peer keyAgreement DID URL.
   * Routing keys aren't Created DIDs, so we look them up in the mediator routing repository.
   */
  private async resolveFromMediatorRouting(
    agentContext: AgentContext,
    kid: string,
    parsedKid: ParsedDid,
    didKeyPublicJwk: Kms.PublicJwk | undefined
  ): Promise<ResolvedRecipientKey | null> {
    // did:key and did:peer resolve locally, so a kid that is not ours never triggers network resolution
    if (!didKeyPublicJwk && parsedKid.method !== 'peer') return null

    try {
      const kidPublicJwk =
        didKeyPublicJwk ??
        getPublicJwkFromVerificationMethod(
          (
            await this.didResolverService.dereferenceVerificationMethod(agentContext, kid, {
              allowedPurposes: ['keyAgreement'],
            })
          ).verificationMethod
        )
      const mediatorRoutingRepository = agentContext.dependencyManager.resolve(DidCommMediatorRoutingRepository)

      const record = await mediatorRoutingRepository.findSingleByQuery(agentContext, {
        routingKeyFingerprints: [kidPublicJwk.fingerprint],
      })
      const routingKey = record?.routingKeysWithKeyId.find((rk) => kidPublicJwk.equals(rk))
      // The KMS agrees on keys with an ECDH curve only, so the Ed25519 routing key of DIDComm v1 cannot open a v2 forward
      if (routingKey?.keyId && routingKey.is(Kms.X25519PublicJwk)) {
        return {
          recipientKey: toKeyAgreementWithKeyId(routingKey, routingKey.keyId, routingKey.kmsBackend),
          matchedKid: kid,
        }
      }
    } catch {}

    return null
  }

  /**
   * Path 3: did:key kid whose public key is a VM on one of our Created DIDs
   * (e.g. did:webvh referenced as did:key). Reverse-lookup by public key.
   */
  private async resolveFromReverseLookup(
    agentContext: AgentContext,
    kid: string,
    kidPublicJwk: Kms.PublicJwk
  ): Promise<ResolvedRecipientKey | null> {
    try {
      const documentService = agentContext.dependencyManager.resolve(DidCommDocumentService)
      const { didDocument, keys } = await documentService.resolveCreatedDidDocumentWithKeysByRecipientKey(
        agentContext,
        kidPublicJwk
      )

      // keyAgreement methods can be embedded instead of listed in verificationMethod (did:peer:4)
      const candidates = [
        ...(didDocument.verificationMethod ?? []),
        ...didDocument.findVerificationMethodsByPurpose(['keyAgreement']),
      ]
      for (const vm of candidates) {
        let vmJwk: Kms.PublicJwk
        try {
          vmJwk = getPublicJwkFromVerificationMethod(vm)
        } catch {
          continue
        }

        if (vmJwk.fingerprint !== kidPublicJwk.fingerprint) continue

        const key = getDidDocumentKeyForVerificationMethod(didDocument, vm, keys)
        const keyId = key?.kmsKeyId ?? vmJwk.legacyKeyId
        return { recipientKey: toKeyAgreementWithKeyId(vmJwk, keyId, key?.kmsBackend), matchedKid: kid }
      }
    } catch (error) {
      if (!(error instanceof RecordNotFoundError)) throw error
    }

    return null
  }

  /**
   * Path 4: did:key kid for a key an out-of-band record holds, found by its fingerprint: an inline service key of an
   * invitation we sent, or the routing we stored for an invitation we received.
   */
  private async resolveFromOutOfBand(
    agentContext: AgentContext,
    kid: string,
    kidPublicJwk: Kms.PublicJwk
  ): Promise<ResolvedRecipientKey | null> {
    const fingerprint = kidPublicJwk.fingerprint

    const outOfBandRepository = agentContext.dependencyManager.resolve(DidCommOutOfBandRepository)
    const outOfBandRecord = await outOfBandRepository.findSingleByQuery(agentContext, {
      $or: [
        { role: DidCommOutOfBandRole.Sender, recipientKeyFingerprints: [fingerprint] },
        { role: DidCommOutOfBandRole.Receiver, recipientRoutingKeyFingerprint: fingerprint },
      ],
    })

    if (outOfBandRecord?.role === DidCommOutOfBandRole.Sender) {
      for (const service of outOfBandRecord.outOfBandInvitation.getInlineServices()) {
        const resolvedService = getResolvedDidcommServiceWithSigningKeyId(
          service,
          outOfBandRecord.invitationInlineServiceKeys
        )
        const recipientKey = resolvedService.recipientKeys.find((rk) => rk.fingerprint === fingerprint)
        if (!recipientKey) continue
        const keyId = recipientKey.hasKeyId ? recipientKey.keyId : recipientKey.legacyKeyId
        return { recipientKey: toKeyAgreementWithKeyId(recipientKey, keyId, recipientKey.kmsBackend), matchedKid: kid }
      }
    }

    if (outOfBandRecord?.role === DidCommOutOfBandRole.Receiver) {
      const recipientRouting = outOfBandRecord.metadata.get(DidCommOutOfBandRecordMetadataKeys.RecipientRouting)
      if (!recipientRouting) return null

      if (recipientRouting.keyAgreementKeyFingerprint === fingerprint) {
        const keyId = recipientRouting.keyAgreementKeyId ?? kidPublicJwk.legacyKeyId
        return {
          recipientKey: toKeyAgreementWithKeyId(kidPublicJwk, keyId, recipientRouting.keyAgreementKmsBackend),
          matchedKid: kid,
        }
      }
    }

    return null
  }
}
