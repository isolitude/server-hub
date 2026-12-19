import type {
  EncryptedIdentityPayload,
  EncryptedWrapperPayload,
} from './passkeyCrypto';
import type { WebAuthnAssertionDTO, WebAuthnAttestationDTO } from './webauthn';

export interface IdentityWrapperDTO extends EncryptedWrapperPayload {
  label: string;
  transports?: string[];
  created_at: number;
  last_used_at: number;
}

export interface CredentialSummaryDTO {
  id: string;
  label: string;
  alg: number;
  transports?: string[];
  has_wrapper: boolean;
  created_at: number;
  last_used_at: number;
}

export interface IdentityBundleDTO {
  identity: EncryptedIdentityPayload & {
    created_at: number;
    rotated_at: number;
  };
  wrappers: IdentityWrapperDTO[];
  credentials: CredentialSummaryDTO[];
}

function baseURL(hubOrigin: string): string {
  return hubOrigin.trim().replace(/\/+$/, '');
}

async function hubFetch<T>(
  hubOrigin: string,
  path: string,
  options: { method?: string; bearer?: string; body?: unknown } = {},
): Promise<T> {
  const headers: Record<string, string> = {};
  if (options.body !== undefined) {
    headers['Content-Type'] = 'application/json';
  }
  if (options.bearer) {
    headers['Authorization'] = `Bearer ${options.bearer}`;
  }
  // Strictly omit cookies so Hub session cookies are NEVER shared with the standalone terminal origin.
  const res = await fetch(`${baseURL(hubOrigin)}${path}`, {
    method: options.method ?? 'GET',
    credentials: 'omit',
    headers,
    body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
  });
  const data = (await res.json().catch(() => ({}))) as T & { error?: string };
  if (!res.ok) {
    throw new Error(data.error || `HTTP ${res.status}`);
  }
  return data;
}

export const hubApi = {
  bootstrapCompletePasskey: (
    hubOrigin: string,
    payload: {
      pending_id: string;
      attestation: WebAuthnAttestationDTO;
      identity: EncryptedIdentityPayload;
      wrapper: EncryptedWrapperPayload;
    },
  ) =>
    hubFetch<{
      username: string;
      recovery_codes: string[];
      exchange_code: string;
      terminal_token: string;
    }>(hubOrigin, '/api/auth/bootstrap/complete-passkey', {
      method: 'POST',
      body: payload,
    }),

  loginCompletePasskey: (
    hubOrigin: string,
    payload: { login_id: string; assertion: WebAuthnAssertionDTO },
  ) =>
    hubFetch<{ exchange_code: string; username: string }>(
      hubOrigin,
      '/api/auth/login/complete-passkey',
      { method: 'POST', body: payload },
    ),

  recoveryResetComplete: (
    hubOrigin: string,
    payload: {
      reset_id: string;
      attestation: WebAuthnAttestationDTO;
      identity: EncryptedIdentityPayload;
      wrapper: EncryptedWrapperPayload;
    },
  ) =>
    hubFetch<{ status: string; terminal_token: string }>(
      hubOrigin,
      '/api/auth/recovery-reset/complete',
      { method: 'POST', body: payload },
    ),

  terminalAuthBegin: (hubOrigin: string) =>
    hubFetch<{ challenge_id: string; challenge: string }>(hubOrigin, '/api/terminal/auth/begin', {
      method: 'POST',
    }),

  terminalAuthComplete: (
    hubOrigin: string,
    payload: { challenge_id: string; assertion: WebAuthnAssertionDTO },
  ) =>
    hubFetch<{ terminal_token: string; username: string; expires_at: number }>(
      hubOrigin,
      '/api/terminal/auth/complete',
      { method: 'POST', body: payload },
    ),

  issueRelayTicketWithBearer: (hubOrigin: string, bearer: string, nodeId: string) =>
    hubFetch<{ ticket: string; node_id: string; mode: string; expires_at: number }>(
      hubOrigin,
      '/api/relay/tickets',
      { method: 'POST', bearer, body: { node_id: nodeId } },
    ),

  getIdentityBundle: (hubOrigin: string, bearer: string) =>
    hubFetch<IdentityBundleDTO>(hubOrigin, '/api/identity/bundle', { bearer }),

  addPasskeyBegin: (hubOrigin: string, bearer: string) =>
    hubFetch<{
      challenge_id: string;
      challenge: string;
      exclude_credentials: string[];
      username: string;
    }>(hubOrigin, '/api/identity/passkeys/begin', { method: 'POST', bearer }),

  addPasskeyComplete: (
    hubOrigin: string,
    bearer: string,
    payload: {
      challenge_id: string;
      attestation: WebAuthnAttestationDTO;
      wrapper: EncryptedWrapperPayload;
    },
  ) =>
    hubFetch<{ status: string; credential_id: string }>(
      hubOrigin,
      '/api/identity/passkeys/complete',
      { method: 'POST', bearer, body: payload },
    ),

  removePasskey: (hubOrigin: string, bearer: string, credentialId: string) =>
    hubFetch<{ status: string }>(
      hubOrigin,
      `/api/identity/passkeys/${encodeURIComponent(credentialId)}`,
      { method: 'DELETE', bearer },
    ),

  rotateIdentityBegin: (hubOrigin: string, bearer: string) =>
    hubFetch<{ challenge_id: string; challenge: string }>(hubOrigin, '/api/identity/rotate/begin', {
      method: 'POST',
      bearer,
    }),

  rotateIdentity: (
    hubOrigin: string,
    bearer: string,
    payload: {
      challenge_id: string;
      assertion: WebAuthnAssertionDTO;
      identity: EncryptedIdentityPayload;
      wrapper: EncryptedWrapperPayload;
    },
  ) =>
    hubFetch<{ status: string; identity_id: string }>(hubOrigin, '/api/identity/rotate', {
      method: 'POST',
      bearer,
      body: payload,
    }),

  restoreIdentityBackup: (
    hubOrigin: string,
    bearer: string,
    payload: {
      identity: EncryptedIdentityPayload;
      wrappers: EncryptedWrapperPayload[];
    },
  ) =>
    hubFetch<{ status: string; identity_id: string }>(hubOrigin, '/api/identity/restore', {
      method: 'POST',
      bearer,
      body: payload,
    }),
};
