import { CredoError } from '../../error'

/**
 * The DID URL dereferencing error codes, or the error of the DID resolution it needed.
 *
 * @see https://www.w3.org/TR/did-1.0/#did-url-dereferencing-metadata
 */
export type DidDereferencingErrorCode =
  | 'invalidDidUrl'
  | 'notFound'
  | 'featureNotSupported'
  | 'invalidDidDocument'
  | (string & {})

/** A DID URL that cannot be dereferenced, with the error code that says why. */
export class DidDereferencingError extends CredoError {
  public constructor(
    message: string,
    public readonly code: DidDereferencingErrorCode,
    public readonly didUrl: string,
    options?: { cause?: Error }
  ) {
    super(message, options)
  }
}
