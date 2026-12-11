import { parseHolderBindingFromCredential } from '../utils'

const did = 'did:example:123'

describe('parseHolderBindingFromCredential', () => {
  it.each([`${did}#key-1`, `${did}/keys/1`, `${did}?key=1`])('accepts the cnf kid %s', (kid) => {
    expect(parseHolderBindingFromCredential({ cnf: { kid } })).toEqual({ method: 'did', didUrl: kid })
  })

  it.each(['#key-1', 'key-1'])('rejects the cnf kid %s, which is not an absolute did url', (kid) => {
    expect(() => parseHolderBindingFromCredential({ cnf: { kid } })).toThrow('Only absolute KIDs for cnf')
  })
})
