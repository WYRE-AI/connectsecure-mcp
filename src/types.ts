/** Operational tiers used for MCP annotations and ENABLE_DESTRUCTIVE gating. Jev classification lives in tiers/*.json and may disagree. */
export type ToolTier = 'read' | 'write' | 'destructive';

export interface ConnectSecureCredentials {
  podUrl: string;
  tenantName: string;
  clientId: string;
  clientSecret: string;
}

export interface AuthSession {
  accessToken: string;
  userId: string;
  /** Absolute expiry (ms since epoch). Always < 2h from mint. */
  expiresAt: number;
}

export class ArgumentError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'ArgumentError';
  }
}

export class CredentialError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'CredentialError';
  }
}

export class PodUrlError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'PodUrlError';
  }
}

export class ConnectSecureApiError extends Error {
  constructor(
    message: string,
    readonly status?: number,
  ) {
    super(message);
    this.name = 'ConnectSecureApiError';
  }
}

export class ConnectSecureAuthError extends ConnectSecureApiError {
  constructor(message: string, status = 401) {
    super(message, status);
    this.name = 'ConnectSecureAuthError';
  }
}
