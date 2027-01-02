/**
 * Small pluggable HTTP/WS Policy Enforcement Point (PEP) pipeline.
 *
 * Applications register their own route rules; the pipeline guarantees:
 *   1. Strict multi-value sensitive HTTP header validation runs first (fail-closed 400).
 *   2. Inbound compressed payloads (`Content-Encoding` != `identity`) are rejected with 415.
 *   3. Strict URL normalization runs before any rule (fail-closed 403), and allowed verdicts
 *      carry `normalizedPath` so upstream forwarding NEVER uses raw `req.url`.
 *   4. Rules run in registration order; the first decisive verdict wins.
 *   5. Fail-closed default deny when no rule explicitly allows a request.
 */

import {
  scrubInboundHeaders,
  scrubOutboundHeaders,
  validateInboundContentEncoding,
  validateSensitiveHeaders,
  type HeaderMap,
} from './headers.js';
import { parseSafeRequestUrl } from './url.js';

export type PepVerdict<TMeta = unknown> =
  | { readonly allowed: true; readonly normalizedPath?: string; readonly metadata?: TMeta }
  | {
      readonly allowed: false;
      readonly status: number;
      readonly code: string;
      readonly message: string;
    };

export type PepPreparedForward<TMeta = unknown> =
  | {
      readonly allowed: true;
      readonly method: string;
      readonly pathname: string;
      readonly normalizedPath: string;
      readonly headers: Record<string, string | string[]>;
      readonly metadata?: TMeta;
    }
  | {
      readonly allowed: false;
      readonly status: number;
      readonly code: string;
      readonly message: string;
    };

export interface PepHttpRequest<TCaller = unknown> {
  readonly caller: TCaller;
  readonly method: string;
  readonly rawPath: string;
  readonly headers?: HeaderMap;
  readonly body?: unknown;
}

export interface PepHttpContext<TCaller = unknown> extends PepHttpRequest<TCaller> {
  readonly pathname: string;
  readonly searchParams: URLSearchParams;
  readonly normalizedPath: string;
}

export interface PepWsUpgradeRequest<TCaller = unknown> {
  readonly caller: TCaller;
  readonly rawPath: string;
  readonly protocols?: readonly string[];
  readonly headers?: HeaderMap;
}

export interface PepWsUpgradeContext<TCaller = unknown> extends PepWsUpgradeRequest<TCaller> {
  readonly pathname: string;
  readonly searchParams: URLSearchParams;
  readonly normalizedPath: string;
}

/**
 * A route rule returns a decisive `PepVerdict`, or `undefined` to pass to the next rule.
 */
export type PepHttpRule<TCaller = unknown, TMeta = unknown> = (
  ctx: PepHttpContext<TCaller>,
) => PepVerdict<TMeta> | undefined;

export type PepWsUpgradeRule<TCaller = unknown, TMeta = unknown> = (
  ctx: PepWsUpgradeContext<TCaller>,
) => PepVerdict<TMeta> | undefined;

export interface PepPipelineOptions<TCaller = unknown, TMeta = unknown> {
  readonly httpRules?: readonly PepHttpRule<TCaller, TMeta>[];
  readonly wsRules?: readonly PepWsUpgradeRule<TCaller, TMeta>[];
  readonly extraStripInboundHeaders?: readonly string[];
  readonly extraStripOutboundHeaders?: readonly string[];
  readonly extraSensitiveHeaders?: readonly string[];
}

export class PepPipeline<TCaller = unknown, TMeta = unknown> {
  private readonly httpRules: PepHttpRule<TCaller, TMeta>[];
  private readonly wsRules: PepWsUpgradeRule<TCaller, TMeta>[];
  private readonly extraStripInboundHeaders?: readonly string[];
  private readonly extraStripOutboundHeaders?: readonly string[];
  private readonly extraSensitiveHeaders?: readonly string[];

  constructor(options: PepPipelineOptions<TCaller, TMeta> = {}) {
    this.httpRules = [...(options.httpRules ?? [])];
    this.wsRules = [...(options.wsRules ?? [])];
    this.extraStripInboundHeaders = options.extraStripInboundHeaders;
    this.extraStripOutboundHeaders = options.extraStripOutboundHeaders;
    this.extraSensitiveHeaders = options.extraSensitiveHeaders;
  }

  addHttpRule(rule: PepHttpRule<TCaller, TMeta>): this {
    this.httpRules.push(rule);
    return this;
  }

  addWsRule(rule: PepWsUpgradeRule<TCaller, TMeta>): this {
    this.wsRules.push(rule);
    return this;
  }

  evaluateHttp(req: PepHttpRequest<TCaller>): PepVerdict<TMeta> {
    const headerCheck = validateSensitiveHeaders(req.headers, this.extraSensitiveHeaders);
    if (!headerCheck.ok) {
      return {
        allowed: false,
        status: headerCheck.status,
        code: headerCheck.code,
        message: headerCheck.message,
      };
    }

    const encodingCheck = validateInboundContentEncoding(req.headers);
    if (!encodingCheck.ok) {
      return {
        allowed: false,
        status: encodingCheck.status,
        code: encodingCheck.code,
        message: encodingCheck.message,
      };
    }

    const parsed = parseSafeRequestUrl(req.rawPath);
    if (!parsed.ok) {
      return {
        allowed: false,
        status: parsed.status,
        code: 'gatekeeper/invalid-path',
        message: parsed.reason,
      };
    }

    const ctx: PepHttpContext<TCaller> = {
      ...req,
      method: req.method.toUpperCase(),
      pathname: parsed.pathname,
      searchParams: parsed.searchParams,
      normalizedPath: parsed.normalizedPath,
    };

    for (const rule of this.httpRules) {
      const verdict = rule(ctx);
      if (verdict !== undefined) {
        if (verdict.allowed) {
          return {
            allowed: true,
            normalizedPath: ctx.normalizedPath,
            metadata: verdict.metadata,
          };
        }
        return verdict;
      }
    }

    return {
      allowed: false,
      status: 403,
      code: 'gatekeeper/route-not-allowed',
      message: `Route "${ctx.pathname}" is not allowed (default deny)`,
    };
  }

  /**
   * Evaluates an HTTP request and returns sanitized upstream forwarding parameters:
   * guaranteed normalized path (never raw `req.rawPath`) and scrubbed headers with
   * `accept-encoding: identity` forced.
   */
  prepareUpstreamForward(req: PepHttpRequest<TCaller>): PepPreparedForward<TMeta> {
    const verdict = this.evaluateHttp(req);
    if (!verdict.allowed) {
      return verdict;
    }
    const parsed = parseSafeRequestUrl(req.rawPath);
    if (!parsed.ok) {
      return {
        allowed: false,
        status: parsed.status,
        code: 'gatekeeper/invalid-path',
        message: parsed.reason,
      };
    }
    return {
      allowed: true,
      method: req.method.toUpperCase(),
      pathname: parsed.pathname,
      normalizedPath: parsed.normalizedPath,
      headers: scrubInboundHeaders(req.headers ?? {}, this.extraStripInboundHeaders),
      metadata: verdict.metadata,
    };
  }

  evaluateWsUpgrade(req: PepWsUpgradeRequest<TCaller>): PepVerdict<TMeta> {
    const headerCheck = validateSensitiveHeaders(req.headers, this.extraSensitiveHeaders);
    if (!headerCheck.ok) {
      return {
        allowed: false,
        status: headerCheck.status,
        code: headerCheck.code,
        message: headerCheck.message,
      };
    }

    const parsed = parseSafeRequestUrl(req.rawPath);
    if (!parsed.ok) {
      return {
        allowed: false,
        status: parsed.status,
        code: 'gatekeeper/invalid-path',
        message: parsed.reason,
      };
    }

    const ctx: PepWsUpgradeContext<TCaller> = {
      ...req,
      pathname: parsed.pathname,
      searchParams: parsed.searchParams,
      normalizedPath: parsed.normalizedPath,
    };

    for (const rule of this.wsRules) {
      const verdict = rule(ctx);
      if (verdict !== undefined) {
        if (verdict.allowed) {
          return {
            allowed: true,
            normalizedPath: ctx.normalizedPath,
            metadata: verdict.metadata,
          };
        }
        return verdict;
      }
    }

    return {
      allowed: false,
      status: 403,
      code: 'gatekeeper/ws-route-not-allowed',
      message: `WebSocket route "${ctx.pathname}" is not allowed (default deny)`,
    };
  }

  scrubResponseHeaders(headers: HeaderMap): Record<string, string | string[]> {
    return scrubOutboundHeaders(headers, this.extraStripOutboundHeaders);
  }
}
