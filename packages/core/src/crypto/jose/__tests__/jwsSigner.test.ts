import { jwsSignerFromHeader } from '../jwsSigner'

const issuer = 'did:web:issuer.example'
const otherDid = 'did:web:signer.example'
const alg = 'EdDSA'

describe('jwsSignerFromHeader', () => {
  test.each([
    ['#key-1', issuer, `${issuer}#key-1`],
    [`${issuer}#key-1`, issuer, `${issuer}#key-1`],
    [`${issuer}/keys/1`, issuer, `${issuer}/keys/1`],
    [`${issuer}?key=1`, undefined, `${issuer}?key=1`],
  ])('takes the kid %s with iss %s as %s', (kid, iss, didUrl) => {
    expect(jwsSignerFromHeader({ header: { alg, kid }, issuer: iss })).toEqual({ method: 'did', alg, didUrl })
  })

  test('rejects an absolute kid of another DID than the iss', () => {
    expect(() => jwsSignerFromHeader({ header: { alg, kid: `${otherDid}#key-1` }, issuer })).toThrow(
      `JWT 'kid' '${otherDid}#key-1' is not a DID URL of the 'iss' DID '${issuer}'`
    )
  })

  test.each(['/keys/1', '?key=1', 'key-1'])('rejects the kid %s', (kid) => {
    expect(() => jwsSignerFromHeader({ header: { alg, kid }, issuer })).toThrow(
      "JWT 'kid' must be a DID URL, or a fragment of the 'iss' DID"
    )
  })

  test('rejects a JWT without kid', () => {
    expect(() => jwsSignerFromHeader({ header: { alg }, issuer })).toThrow(
      "JWT has no 'kid', which is required when the signer is a DID"
    )
  })

  test('rejects a relative kid without a DID iss', () => {
    expect(() => jwsSignerFromHeader({ header: { alg, kid: '#key-1' } })).toThrow(
      "JWT 'kid' must be a DID URL, or a fragment of the 'iss' DID"
    )
  })
})
