import type { AgentContext } from '../../../agent'
import { InjectionSymbols } from '../../../constants'
import { CredoError } from '../../../error'
import type { Logger } from '../../../logger'
import { inject, injectable } from '../../../plugins'
import { JsonTransformer } from '../../../utils'
import { CacheModuleConfig } from '../../cache'
import { DidsModuleConfig } from '../DidsModuleConfig'
import { DidDocument } from '../domain'
import type { DidResolver } from '../domain/DidResolver'
import { getDidUrlQueryParameterNames, parseDid, tryParseDid } from '../domain/parse'
import { DidRepository } from '../repository'
import type {
  DidDereferenceVerificationMethodOptions,
  DidDereferencingOptions,
  DidDereferencingResult,
  DidDocumentMetadata,
  DidResolutionOptions,
  DidResolutionResult,
  ParsedDid,
} from '../types'

// DID Core defines these to select a version, build a service endpoint url or check integrity, which dereferencing does
// not yet support
const UNSUPPORTED_DID_URL_PARAMETERS = ['versionId', 'versionTime', 'service', 'relativeRef', 'hl']

@injectable()
export class DidResolverService {
  private logger: Logger
  private didsModuleConfig: DidsModuleConfig
  private didRepository: DidRepository

  public constructor(
    @inject(InjectionSymbols.Logger) logger: Logger,
    didsModuleConfig: DidsModuleConfig,
    didRepository: DidRepository
  ) {
    this.logger = logger
    this.didsModuleConfig = didsModuleConfig
    this.didRepository = didRepository
  }

  public async resolve(
    agentContext: AgentContext,
    didUrl: string,
    options: DidResolutionOptions = {}
  ): Promise<DidResolutionResult> {
    this.logger.debug(`resolving didUrl ${didUrl}`)

    const result = {
      didResolutionMetadata: {},
      didDocument: null,
      didDocumentMetadata: {},
    }

    let parsed: ParsedDid
    try {
      parsed = parseDid(didUrl)
    } catch (_error) {
      return {
        ...result,
        didResolutionMetadata: { error: 'invalidDid' },
      }
    }

    const resolver = this.findResolver(parsed)
    if (!resolver) {
      return {
        ...result,
        didResolutionMetadata: {
          error: 'unsupportedDidMethod',
          message: `No did resolver registered for did method ${parsed.method}`,
        },
      }
    }

    // extract caching options and set defaults
    const {
      useCache = true,
      cacheDurationInSeconds = 300,
      persistInCache = true,
      useLocalCreatedDidRecord = true,
    } = options
    const { cacheKey, cacheScope } = this.getCacheKeyAndScope(parsed)

    // A path or query may select another version, but the cache and local record hold only the current one
    const hasSelector = parsed.path !== undefined || parsed.query !== undefined

    if (resolver.allowsCaching && useCache && !hasSelector) {
      const cache = agentContext.dependencyManager.resolve(CacheModuleConfig).cache
      const cachedDidDocument = await cache.get<DidResolutionResult & { didDocument: Record<string, unknown> }>(
        agentContext,
        cacheKey,
        { scope: cacheScope }
      )

      if (cachedDidDocument) {
        return this.ensureDidDocumentIdMatchesDid(parsed, {
          ...cachedDidDocument,
          didDocument: JsonTransformer.fromJSON(cachedDidDocument.didDocument, DidDocument),
          didResolutionMetadata: {
            ...cachedDidDocument.didResolutionMetadata,
            servedFromCache: true,
          },
        })
      }
    }

    // TODO: we should store the document for future reference
    if (resolver.allowsLocalDidRecord && useLocalCreatedDidRecord && !hasSelector) {
      // TODO: did should have tag whether a did document is present in the did record
      const [didRecord] = await this.didRepository.getCreatedDids(agentContext, {
        did: parsed.did,
      })

      if (didRecord?.didDocument) {
        return this.ensureDidDocumentIdMatchesDid(parsed, {
          didDocument: didRecord.didDocument,
          didDocumentMetadata: {},
          didResolutionMetadata: {
            servedFromCache: false,
            servedFromDidRecord: true,
          },
        })
      }
    }

    let resolutionResult = this.ensureDidDocumentIdMatchesDid(
      parsed,
      await resolver.resolve(agentContext, parsed.did, parsed, options)
    )
    // Avoid overwriting existing document
    resolutionResult = {
      ...resolutionResult,
      didResolutionMetadata: {
        ...resolutionResult.didResolutionMetadata,
        resolutionTime: Date.now(),
        // Did resolver implementation might use did method specific caching strategy
        // We only set to false if not defined by the resolver
        servedFromCache: resolutionResult.didResolutionMetadata.servedFromCache ?? false,
      },
    }

    if (resolutionResult.didDocument && resolver.allowsCaching && persistInCache && !hasSelector) {
      const cache = agentContext.dependencyManager.resolve(CacheModuleConfig).cache
      await cache.set(
        agentContext,
        cacheKey,
        {
          ...resolutionResult,
          didDocument: resolutionResult.didDocument.toJSON(),
        },
        // Set cache duration
        cacheDurationInSeconds,
        { scope: cacheScope }
      )
    }

    return resolutionResult
  }

  /**
   * Resolve a did document. This uses the default resolution options, and thus
   * will use caching if available.
   */
  public async resolveDidDocument(agentContext: AgentContext, didUrl: string) {
    const {
      didDocument,
      didResolutionMetadata: { error, message },
    } = await this.resolve(agentContext, didUrl)

    if (!didDocument) {
      throw new CredoError(`Unable to resolve did document for did '${didUrl}': ${error} ${message}`)
    }
    return didDocument
  }

  public async dereference(
    agentContext: AgentContext,
    didUrl: string,
    options: DidDereferencingOptions = {}
  ): Promise<DidDereferencingResult> {
    const failed = (error: string, message?: string): DidDereferencingResult => ({
      dereferencingMetadata: { error, message },
      contentStream: null,
      contentMetadata: {},
    })

    const resolved = await this.resolveForDereferencing(agentContext, didUrl, options)
    if ('error' in resolved) return failed(resolved.error, resolved.message)
    const { didDocument, didDocumentMetadata, resourceId } = resolved

    if (resourceId === didDocument.id) {
      return {
        dereferencingMetadata: { contentType: 'application/did+ld+json' },
        contentStream: didDocument,
        contentMetadata: didDocumentMetadata,
      }
    }

    let resource: ReturnType<DidDocument['findResourceById']>
    try {
      resource = didDocument.findResourceById(resourceId)
    } catch (error) {
      return failed('invalidDidDocument', error.message)
    }
    if (!resource) return failed('notFound', `Unable to locate resource with id '${didUrl}'`)

    return { dereferencingMetadata: {}, contentStream: resource, contentMetadata: {} }
  }

  public async dereferenceVerificationMethod(
    agentContext: AgentContext,
    didUrl: string,
    { allowedPurposes, ...options }: DidDereferenceVerificationMethodOptions = {}
  ) {
    const resolved = await this.resolveForDereferencing(agentContext, didUrl, options)
    // The same message as resolveDidDocument, which migrated callers used before
    if ('error' in resolved) {
      throw new CredoError(`Unable to resolve did document for did '${didUrl}': ${resolved.error} ${resolved.message}`)
    }

    const { didDocument, resourceId } = resolved
    return { verificationMethod: didDocument.dereferenceKey(resourceId, allowedPurposes), didDocument }
  }

  /**
   * Resolves a did url once for dereferencing and returns the id it names in the document. With document selection the
   * whole did url is tried first, then, without a path, its fragment; a fragment after a path is not supported.
   * https://www.w3.org/TR/did-1.0/#did-url-dereferencing
   */
  private async resolveForDereferencing(
    agentContext: AgentContext,
    didUrl: string,
    { resolutionOptions, allowDocumentSelection }: DidDereferencingOptions
  ): Promise<
    | { didDocument: DidDocument; didDocumentMetadata: DidDocumentMetadata; resourceId: string }
    | { error: string; message?: string }
  > {
    const parsed = tryParseDid(didUrl)
    if (!parsed) return { error: 'invalidDidUrl', message: `Invalid did url '${didUrl}'` }
    const { did, path, query, fragment } = parsed

    let parameterNames: string[]
    try {
      parameterNames = query === undefined ? [] : getDidUrlQueryParameterNames(query)
    } catch {
      return { error: 'invalidDidUrl', message: `Invalid percent-encoding in the query of did url '${didUrl}'` }
    }

    const unsupportedParameter = parameterNames.find((name) => UNSUPPORTED_DID_URL_PARAMETERS.includes(name))
    if (unsupportedParameter) {
      return {
        error: 'featureNotSupported',
        message: `The did url parameter '${unsupportedParameter}' is not supported`,
      }
    }

    const { didDocument, didDocumentMetadata, didResolutionMetadata } = await this.resolve(
      agentContext,
      allowDocumentSelection ? didUrl : did,
      resolutionOptions
    )
    if (!didDocument) {
      return { error: didResolutionMetadata.error ?? 'notFound', message: didResolutionMetadata.message }
    }

    // A conflicting definition of the whole did url counts as found, so the caller's lookup reports the conflict
    const hasWholeDidUrl = () => {
      try {
        return didDocument.findResourceById(didUrl) !== undefined
      } catch {
        return true
      }
    }
    if (!allowDocumentSelection || fragment === undefined || hasWholeDidUrl()) {
      return { didDocument, didDocumentMetadata, resourceId: didUrl }
    }
    if (path) return { error: 'featureNotSupported', message: 'A fragment after a path is not supported' }

    return { didDocument, didDocumentMetadata, resourceId: `${did}#${fragment}` }
  }

  public async invalidateCacheForDid(agentContext: AgentContext, did: string) {
    const cache = agentContext.dependencyManager.resolve(CacheModuleConfig).cache

    let parsed: ParsedDid
    try {
      parsed = parseDid(did)
    } catch (_error) {
      // If the did is invalid, there is no cache to invalidate, so we can just return
      return
    }

    const { cacheKey, cacheScope } = this.getCacheKeyAndScope(parsed)
    await cache.remove(agentContext, cacheKey, { scope: cacheScope })
  }

  private ensureDidDocumentIdMatchesDid(parsed: ParsedDid, result: DidResolutionResult): DidResolutionResult {
    const id = result.didDocument?.id
    if (!id || id === parsed.did) return result

    return {
      didDocument: null,
      didDocumentMetadata: {},
      didResolutionMetadata: {
        error: 'invalidDidDocument',
        message: `DID document id '${id}' does not match the resolved did '${parsed.did}'`,
      },
    }
  }

  private getCacheKeyAndScope(parsed: ParsedDid): { cacheKey: string; cacheScope: 'context' | 'global' } {
    return {
      cacheKey: `did:resolver:${parsed.did}`,
      cacheScope: this.didsModuleConfig.getCacheScope(parsed.method),
    }
  }

  private findResolver(parsed: ParsedDid): DidResolver | null {
    return this.didsModuleConfig.resolvers.find((r) => r.supportedMethods.includes(parsed.method)) ?? null
  }

  /**
   * Whether a did document stored on a created did record can be used instead of resolving the did. The resolver
   * of the method decides, and for a method without a resolver the record is the only source.
   */
  public allowsLocalDidRecord(did: string): boolean {
    const parsed = tryParseDid(did)
    const resolver = parsed ? this.findResolver(parsed) : null
    return !resolver || resolver.allowsLocalDidRecord === true
  }

  /**
   * Get all supported did methods for the did resolver.
   */
  public get supportedMethods() {
    return Array.from(new Set(this.didsModuleConfig.resolvers.flatMap((r) => r.supportedMethods)))
  }
}
