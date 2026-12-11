// TODO: delete this file when Credo can depend on `@owf/jose`, and import `jwsSignerFromHeader` and `jwsHeaderFromSigner`
// from it where these are used, with `allowedSignerMethods: ['did']` for `jwsSignerFromHeader`.
import { CredoError } from '../../error'
import { tryParseDid } from '../../modules/dids/domain/parse'
import { isDid } from '../../utils/did'

/** A JWS signer identified by a DID URL, as `JwsSignerDid` of `@owf/jose`. */
export interface JwsSignerDid {
  method: 'did'
  alg: string
  didUrl: string
}

export function jwsHeaderFromSigner(signer: JwsSignerDid) {
  return { alg: signer.alg, kid: signer.didUrl }
}

/** VC-JOSE-COSE requires a `kid` when the key is a DID URL, so there is no lookup by `iss` alone. */
export function jwsSignerFromHeader({
  header: { alg, kid },
  issuer,
}: {
  header: { alg: string; kid?: unknown }
  issuer?: string
}): JwsSignerDid {
  if (kid === undefined) {
    throw new CredoError(`JWT has no 'kid', which is required when the signer is a DID`)
  }

  if (typeof kid === 'string' && isDid(kid)) {
    if (issuer !== undefined && tryParseDid(kid)?.did !== issuer) {
      throw new CredoError(`JWT 'kid' '${kid}' is not a DID URL of the 'iss' DID '${issuer}'`)
    }
    return { method: 'did', alg, didUrl: kid }
  }

  if (typeof kid === 'string' && kid.startsWith('#') && issuer !== undefined && isDid(issuer)) {
    return { method: 'did', alg, didUrl: `${issuer}${kid}` }
  }

  throw new CredoError(`JWT 'kid' must be a DID URL, or a fragment of the 'iss' DID`)
}
