import type { AgentContext } from '../../../agent'
import type { DidResolutionOptions, DidResolutionResult, ParsedDid } from '../types'

export interface DidResolver {
  readonly supportedMethods: string[]
  readonly allowsCaching: boolean

  /**
   * Whether the resolver allows using a local created did document from
   * a did record to resolve the did document.
   *
   * Without it, a created did is always resolved, also to sign or encrypt with its keys, and a stored document is not
   * used when the resolution fails.
   *
   * @default false
   * @todo make required in 0.6.0
   */
  readonly allowsLocalDidRecord?: boolean

  resolve(
    agentContext: AgentContext,
    did: string,
    parsed: ParsedDid,
    didResolutionOptions: DidResolutionOptions
  ): Promise<DidResolutionResult>
}
