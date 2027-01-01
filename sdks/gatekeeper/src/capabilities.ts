/**
 * Domain-agnostic capability and action matching helpers.
 *
 * Enforces Deny-Overrides precedence with fail-closed default deny.
 */

import type { PolicyTicketClaims } from './ticket.js';

/**
 * Matches a capability action against a pattern.
 * Supported wildcards:
 *   - `*` matches every non-empty action
 *   - `prefix/*` matches `prefix/...`
 *   - `prefix:*` matches `prefix:...`
 *   - exact string equality
 */
export function matchesActionPattern(pattern: string, action: string): boolean {
  if (!pattern || !action) return false;
  if (pattern === '*' || pattern === action) return true;
  if (pattern.endsWith('/*')) {
    const prefix = pattern.slice(0, -1); // keep trailing '/'
    return action.startsWith(prefix);
  }
  if (pattern.endsWith(':*')) {
    const prefix = pattern.slice(0, -1); // keep trailing ':'
    return action.startsWith(prefix);
  }
  return false;
}

export interface ActionEvaluationInput {
  readonly allow?: readonly string[];
  readonly deny?: readonly string[];
  readonly isOwner?: boolean;
}

/**
 * Evaluates a single capability action against allow/deny lists.
 * Deny always takes precedence over owner and allow; default is fail-closed (`false`).
 */
export function evaluateActionRules(rules: ActionEvaluationInput, action: string): boolean {
  if (!action || !action.trim()) return false;
  if (Array.isArray(rules.deny) && rules.deny.some((p) => matchesActionPattern(p, action))) {
    return false;
  }
  if (rules.isOwner === true) {
    return true;
  }
  if (Array.isArray(rules.allow) && rules.allow.some((p) => matchesActionPattern(p, action))) {
    return true;
  }
  return false;
}

/**
 * Evaluates a single capability action against verified policy ticket claims.
 */
export function evaluateTicketAction(claims: PolicyTicketClaims, action: string): boolean {
  return evaluateActionRules(
    {
      allow: claims.allow,
      deny: claims.deny,
      isOwner: claims.is_owner === true,
    },
    action,
  );
}
