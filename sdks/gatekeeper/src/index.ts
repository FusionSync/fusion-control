export {
  parseEd25519PublicKey,
  verifyPolicyTicket,
  type PolicyTicketActionRule,
  type PolicyTicketClaims,
  type PolicyTicketConditions,
  type VerifyPolicyTicketOptions,
  type VerifyPolicyTicketResult,
} from './ticket.js';

export {
  ChannelTicketGuard,
  createChannelTicketGuard,
  resolveEffectiveTicketConditions,
  type ActiveChannelHandle,
  type ChannelAdmitInput,
  type ChannelAdmitResult,
  type ChannelRevokeCriteria,
  type ChannelRevokeResult,
  type ChannelTicketGuardOptions,
  type PublicKeySource,
  type RegisterChannelDenied,
  type RegisterChannelResult,
} from './channel-ticket-guard.js';

export {
  DEFAULT_BLOCKED_CIDRS,
  DEFAULT_LOOPBACK_CIDRS,
  TargetAddressJail,
  createTargetAddressJail,
  isIpInCidrs,
  isIpInParsedCidrs,
  isPortInRanges,
  normalizeIpAddress,
  parseCidr,
  parsePortRanges,
  parsePortSpec,
  type DnsLookupAddress,
  type DnsResolver,
  type ParsedCidr,
  type ParsedIpAddress,
  type PortRange,
  type TargetAddressJailOptions,
  type TargetAddressVerdict,
} from './target-address-jail.js';

export {
  evaluateActionRules,
  evaluateTicketAction,
  matchesActionPattern,
  type ActionEvaluationInput,
} from './capabilities.js';

export {
  PathJail,
  canonicalizeRootList,
  createPathJail,
  isCanonicalPathWithinRoots,
  isPathWithinAllowedRoots,
  resolveCanonicalPath,
  resolveCanonicalRootStrict,
  resolveVerifiedPathWithinRoots,
} from './path-jail.js';

export {
  buildNormalizedUpstreamUrl,
  parseSafeRequestUrl,
  type SafeRequestUrlResult,
} from './url.js';

export {
  DEFAULT_SENSITIVE_SINGLE_VALUE_HEADERS,
  DEFAULT_STRIP_INBOUND_HEADERS,
  DEFAULT_STRIP_OUTBOUND_HEADERS,
  firstHeader,
  getAllHeaderValues,
  scrubInboundHeaders,
  scrubOutboundHeaders,
  strictSingleHeader,
  validateInboundContentEncoding,
  validateSensitiveHeaders,
  type HeaderMap,
  type HeaderValidationResult,
} from './headers.js';

export {
  DEFAULT_MAX_DECOMPRESSED_BYTES,
  DecompressionLimitError,
  UnsupportedEncodingError,
  createBoundedDecompressStream,
  createByteLimitTransform,
  decompressBounded,
  decompressUpstreamStream,
  type BoundedDecompressOptions,
} from './decompress.js';

export {
  PepPipeline,
  type PepHttpContext,
  type PepHttpRequest,
  type PepHttpRule,
  type PepPipelineOptions,
  type PepPreparedForward,
  type PepVerdict,
  type PepWsUpgradeContext,
  type PepWsUpgradeRequest,
  type PepWsUpgradeRule,
} from './pipeline.js';
