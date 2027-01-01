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
  canonicalizeRootList,
  isCanonicalPathWithinRoots,
  isPathWithinAllowedRoots,
  resolveCanonicalPath,
  resolveCanonicalRootStrict,
} from './path-jail.js';

export { parseSafeRequestUrl, type SafeRequestUrlResult } from './url.js';

export {
  DEFAULT_STRIP_INBOUND_HEADERS,
  DEFAULT_STRIP_OUTBOUND_HEADERS,
  firstHeader,
  scrubInboundHeaders,
  scrubOutboundHeaders,
  type HeaderMap,
} from './headers.js';

export {
  DEFAULT_MAX_DECOMPRESSED_BYTES,
  DecompressionLimitError,
  UnsupportedEncodingError,
  createBoundedDecompressStream,
  createByteLimitTransform,
  decompressBounded,
  type BoundedDecompressOptions,
} from './decompress.js';

export {
  PepPipeline,
  type PepHttpContext,
  type PepHttpRequest,
  type PepHttpRule,
  type PepPipelineOptions,
  type PepVerdict,
  type PepWsUpgradeContext,
  type PepWsUpgradeRequest,
  type PepWsUpgradeRule,
} from './pipeline.js';
