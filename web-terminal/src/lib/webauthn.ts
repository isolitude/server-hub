import { b64urlDecode, b64urlEncode, randomBytes } from './passkeyCrypto';

export class PRFUnsupportedError extends Error {
  constructor(
    message = 'This authenticator/browser does not support WebAuthn PRF key derivation. Use a PRF-capable Passkey or the emergency direct_tcp local key mode.',
  ) {
    super(message);
    this.name = 'PRFUnsupportedError';
  }
}

export interface WebAuthnAttestationDTO {
  credential_id: string;
  client_data_json: string;
  attestation_object: string;
  transports?: string[];
  label?: string;
}

export interface WebAuthnAssertionDTO {
  credential_id: string;
  client_data_json: string;
  authenticator_data: string;
  signature: string;
}

interface PRFExtensionResult {
  enabled?: boolean;
  results?: {
    first?: ArrayBuffer | Uint8Array;
  };
}

function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  const buf = new ArrayBuffer(bytes.byteLength);
  new Uint8Array(buf).set(bytes);
  return buf;
}

function extractPRFBytes(extResults: AuthenticationExtensionsClientOutputs): Uint8Array | null {
  const prf = (extResults as { prf?: PRFExtensionResult }).prf;
  const first = prf?.results?.first;
  if (!first) return null;
  const view =
    first instanceof Uint8Array
      ? new Uint8Array(first.buffer, first.byteOffset, first.byteLength)
      : new Uint8Array(first);
  if (view.byteLength === 0) return null;
  const copy = new Uint8Array(view.byteLength);
  copy.set(view);
  return copy;
}

function extractPRFEnabled(extResults: AuthenticationExtensionsClientOutputs): boolean {
  const prf = (extResults as { prf?: PRFExtensionResult }).prf;
  return Boolean(prf?.enabled);
}

export function isWebAuthnAvailable(): boolean {
  return (
    typeof window !== 'undefined' &&
    typeof window.PublicKeyCredential !== 'undefined' &&
    typeof navigator !== 'undefined' &&
    typeof navigator.credentials !== 'undefined'
  );
}

function buildAttestationDTO(
  cred: PublicKeyCredential,
  label: string,
): WebAuthnAttestationDTO {
  const resp = cred.response as AuthenticatorAttestationResponse;
  const transports =
    typeof resp.getTransports === 'function' ? resp.getTransports() : undefined;
  return {
    credential_id: b64urlEncode(new Uint8Array(cred.rawId)),
    client_data_json: b64urlEncode(new Uint8Array(resp.clientDataJSON)),
    attestation_object: b64urlEncode(new Uint8Array(resp.attestationObject)),
    transports,
    label: label.trim() || 'Passkey',
  };
}

function buildAssertionDTO(cred: PublicKeyCredential): WebAuthnAssertionDTO {
  const resp = cred.response as AuthenticatorAssertionResponse;
  return {
    credential_id: b64urlEncode(new Uint8Array(cred.rawId)),
    client_data_json: b64urlEncode(new Uint8Array(resp.clientDataJSON)),
    authenticator_data: b64urlEncode(new Uint8Array(resp.authenticatorData)),
    signature: b64urlEncode(new Uint8Array(resp.signature)),
  };
}

/**
 * Creates a resident Passkey bound strictly to window.location.hostname (standalone terminal rpId)
 * and extracts its 32-byte PRF output. If create() signals prf.enabled without returning output,
 * immediately runs a follow-up get() with the same salt. Throws PRFUnsupportedError if unavailable.
 */
export async function createPasskeyWithPRF(params: {
  challenge: string;
  username: string;
  label: string;
  prfSalt?: Uint8Array;
  excludeCredentialIds?: string[];
}): Promise<{ attestation: WebAuthnAttestationDTO; prfSalt: Uint8Array; prfOutput: Uint8Array }> {
  if (!isWebAuthnAvailable()) {
    throw new PRFUnsupportedError('WebAuthn is not available in this browser context.');
  }

  const prfSalt = params.prfSalt ?? randomBytes(32);
  const userId = randomBytes(16);
  const excludeCredentials: PublicKeyCredentialDescriptor[] = (
    params.excludeCredentialIds ?? []
  ).map((id) => ({
    type: 'public-key',
    id: toArrayBuffer(b64urlDecode(id)),
  }));

  const createOptions: CredentialCreationOptions = {
    publicKey: {
      rp: {
        name: 'server-hub Trusted Terminal',
        id: window.location.hostname,
      },
      user: {
        id: toArrayBuffer(userId),
        name: params.username,
        displayName: params.username,
      },
      challenge: toArrayBuffer(b64urlDecode(params.challenge)),
      pubKeyCredParams: [
        { type: 'public-key', alg: -7 }, // ES256
        { type: 'public-key', alg: -8 }, // EdDSA
        { type: 'public-key', alg: -257 }, // RS256
      ],
      authenticatorSelection: {
        residentKey: 'required',
        userVerification: 'required',
      },
      excludeCredentials,
      attestation: 'none',
      timeout: 120_000,
      extensions: {
        prf: {
          eval: { first: toArrayBuffer(prfSalt) },
        },
      } as AuthenticationExtensionsClientInputs,
    },
  };

  const created = (await navigator.credentials.create(createOptions)) as PublicKeyCredential | null;
  if (!created) {
    throw new Error('Passkey creation cancelled.');
  }

  const extResults = created.getClientExtensionResults();
  let prfOutput = extractPRFBytes(extResults);
  const attestation = buildAttestationDTO(created, params.label);

  if (!prfOutput) {
    if (!extractPRFEnabled(extResults)) {
      throw new PRFUnsupportedError();
    }
    // Two-step PRF retrieval for authenticators that report prf.enabled on create() only.
    const followUp = (await navigator.credentials.get({
      publicKey: {
        rpId: window.location.hostname,
        challenge: toArrayBuffer(randomBytes(32)),
        userVerification: 'required',
        allowCredentials: [
          {
            type: 'public-key',
            id: toArrayBuffer(new Uint8Array(created.rawId)),
          },
        ],
        timeout: 120_000,
        extensions: {
          prf: {
            eval: { first: toArrayBuffer(prfSalt) },
          },
        } as AuthenticationExtensionsClientInputs,
      },
    })) as PublicKeyCredential | null;
    if (!followUp) {
      throw new Error('Passkey PRF verification cancelled.');
    }
    prfOutput = extractPRFBytes(followUp.getClientExtensionResults());
    if (!prfOutput) {
      throw new PRFUnsupportedError();
    }
  }

  return { attestation, prfSalt, prfOutput };
}

/**
 * Performs a standard WebAuthn assertion (NO PRF requested) for Hub 2FA login or terminal auth.
 */
export async function assertPasskeyForAuth(params: {
  challenge: string;
  allowCredentialIds?: string[];
}): Promise<WebAuthnAssertionDTO> {
  if (!isWebAuthnAvailable()) {
    throw new Error('WebAuthn is not available in this browser context.');
  }
  const allowCredentials: PublicKeyCredentialDescriptor[] | undefined =
    params.allowCredentialIds && params.allowCredentialIds.length > 0
      ? params.allowCredentialIds.map((id) => ({
          type: 'public-key',
          id: toArrayBuffer(b64urlDecode(id)),
        }))
      : undefined;

  const asserted = (await navigator.credentials.get({
    publicKey: {
      rpId: window.location.hostname,
      challenge: toArrayBuffer(b64urlDecode(params.challenge)),
      userVerification: 'required',
      allowCredentials,
      timeout: 120_000,
    },
  })) as PublicKeyCredential | null;
  if (!asserted) {
    throw new Error('Passkey verification cancelled.');
  }
  return buildAssertionDTO(asserted);
}

/**
 * Unlocks an encrypted SSH identity using WebAuthn PRF (eval for 1 wrapper, evalByCredential for many).
 * Never serializes or exposes prfOutput to any network API.
 */
export async function unlockPasskeyWithPRF(params: {
  wrappers: Array<{ credential_id: string; prf_salt: string; transports?: string[] }>;
  challenge?: string;
}): Promise<{ credentialId: string; prfOutput: Uint8Array; assertion: WebAuthnAssertionDTO }> {
  if (!isWebAuthnAvailable()) {
    throw new PRFUnsupportedError('WebAuthn is not available in this browser context.');
  }
  if (params.wrappers.length === 0) {
    throw new Error('No Passkey wrappers available to unlock SSH identity.');
  }

  const allowCredentials: PublicKeyCredentialDescriptor[] = params.wrappers.map((w) => ({
    type: 'public-key',
    id: toArrayBuffer(b64urlDecode(w.credential_id)),
    transports: w.transports as AuthenticatorTransport[] | undefined,
  }));

  const challengeBytes = params.challenge ? b64urlDecode(params.challenge) : randomBytes(32);

  let prfInput: Record<string, unknown>;
  if (params.wrappers.length === 1) {
    prfInput = { eval: { first: toArrayBuffer(b64urlDecode(params.wrappers[0].prf_salt)) } };
  } else {
    const evalByCredential: Record<string, { first: ArrayBuffer }> = {};
    for (const w of params.wrappers) {
      evalByCredential[w.credential_id] = { first: toArrayBuffer(b64urlDecode(w.prf_salt)) };
    }
    prfInput = { evalByCredential };
  }

  const cred = (await navigator.credentials.get({
    publicKey: {
      rpId: window.location.hostname,
      challenge: toArrayBuffer(challengeBytes),
      userVerification: 'required',
      allowCredentials,
      timeout: 120_000,
      extensions: {
        prf: prfInput,
      } as AuthenticationExtensionsClientInputs,
    },
  })) as PublicKeyCredential | null;

  if (!cred) {
    throw new Error('Passkey unlock cancelled.');
  }
  const prfOutput = extractPRFBytes(cred.getClientExtensionResults());
  if (!prfOutput) {
    throw new PRFUnsupportedError();
  }
  return {
    credentialId: b64urlEncode(new Uint8Array(cred.rawId)),
    prfOutput,
    assertion: buildAssertionDTO(cred),
  };
}
