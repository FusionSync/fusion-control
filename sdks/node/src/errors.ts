/**
 * Typed error raised when fusion-control returns a non-2xx HTTP response.
 */
export class FusionApiError extends Error {
  readonly status: number;
  readonly code: string;
  readonly details: unknown;

  constructor(status: number, code: string, message: string, details?: unknown) {
    super(message);
    this.name = 'FusionApiError';
    this.status = status;
    this.code = code;
    this.details = details;
    Object.setPrototypeOf(this, new.target.prototype);
  }
}

export function isFusionApiError(err: unknown): err is FusionApiError {
  return err instanceof FusionApiError;
}
