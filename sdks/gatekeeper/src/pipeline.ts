/**
 * Small pluggable HTTP/WS Policy Enforcement Point (PEP) pipeline.
 *
 * Applications register their own route rules; the pipeline guarantees:
 *   1. Strict URL normalization runs first (fail-closed on bad/traversal/protocol-relative URLs).
 *   2. Rules run in registration order; the first decisive verdict wins.
 *   3. Fail-closed default deny when no rule explicitly allows a request.
 */

import { scrubOutboundHeaders, type HeaderMap } from './headers.js';
import { parseSafeRequestUrl } from './url.js';

export type PepVerdict<TMeta = unknown> =
  | { readonly allowed: true; readonly metadata?: TMeta }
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
  readonly extraStripOutboundHeaders?: readonly string[];
}

export class PepPipeline<TCaller = unknown, TMeta = unknown> {
  private readonly httpRules: PepHttpRule<TCaller, TMeta>[];
  private readonly wsRules: PepWsUpgradeRule<TCaller, TMeta>[];
  private readonly extraStripOutboundHeaders?: readonly string[];

  constructor(options: PepPipelineOptions<TCaller, TMeta> = {}) {
    this.httpRules = [...(options.httpRules ?? [])];
    this.wsRules = [...(options.wsRules ?? [])];
    this.extraStripOutboundHeaders = options.extraStripOutboundHeaders;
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
    const parsed = parseSafeRequestUrl(req.rawPath);
    if (!parsed.ok) {
      return {
        allowed: false,
        status: 403,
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

  evaluateWsUpgrade(req: PepWsUpgradeRequest<TCaller>): PepVerdict<TMeta> {
    const parsed = parseSafeRequestUrl(req.rawPath);
    if (!parsed.ok) {
      return {
        allowed: false,
        status: 403,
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
