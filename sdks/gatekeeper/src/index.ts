export {
  parseEd25519PublicKey,
  verifyPolicyTicket,
  type PolicyTicketClaims,
  type PolicyTicketConditions,
  type VerifyPolicyTicketOptions,
  type VerifyPolicyTicketResult,
} from './ticket.js';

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
