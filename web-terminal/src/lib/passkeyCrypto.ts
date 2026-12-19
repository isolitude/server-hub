const textEnc = new TextEncoder();

export const IDENTITY_KDF_PARAMS = JSON.stringify({
  alg: 'HKDF-SHA-256',
  wrap: 'AES-256-GCM',
});

export interface EncryptedIdentityPayload {
  id: string;
  version: number;
  key_type: string;
  ciphertext: string; // base64url
  nonce: string; // base64url (12 bytes)
}

export interface EncryptedWrapperPayload {
  credential_id: string;
  prf_salt: string; // base64url (32 bytes)
  wrapped_dek: string; // base64url (48 bytes)
  wrap_nonce: string; // base64url (12 bytes)
  kdf_params: string;
}

export interface EncryptedIdentityBackupV1 {
  format: 'server-hub-ssh-identity-backup';
  version: 1;
  rp_id: string;
  identity: EncryptedIdentityPayload;
  wrappers: EncryptedWrapperPayload[];
  exported_at: string;
}

function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  const buf = new ArrayBuffer(bytes.byteLength);
  new Uint8Array(buf).set(bytes);
  return buf;
}

export function zeroBytes(...items: Array<Uint8Array | null | undefined>): void {
  for (const item of items) {
    if (item) {
      item.fill(0);
    }
  }
}

export function randomBytes(len: number): Uint8Array {
  const out = new Uint8Array(len);
  crypto.getRandomValues(out);
  return out;
}

export function b64urlEncode(bytes: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < bytes.byteLength; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

export function b64urlDecode(raw: string): Uint8Array {
  const padded = raw.trim().replace(/-/g, '+').replace(/_/g, '/');
  const padLen = (4 - (padded.length % 4)) % 4;
  const binary = atob(padded + '='.repeat(padLen));
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

function identityKeyAAD(identityId: string): ArrayBuffer {
  return toArrayBuffer(textEnc.encode(`server-hub-ssh-identity:v1:${identityId}:ssh_private_key`));
}

function dekWrapAAD(identityId: string, credentialId: string): ArrayBuffer {
  return toArrayBuffer(
    textEnc.encode(`server-hub-ssh-identity:v1:${identityId}:dek_wrap:${credentialId}`),
  );
}

async function deriveKEK(
  prfOutput: Uint8Array,
  prfSalt: Uint8Array,
  identityId: string,
  credentialId: string,
): Promise<CryptoKey> {
  const ikm = await crypto.subtle.importKey('raw', toArrayBuffer(prfOutput), 'HKDF', false, [
    'deriveKey',
  ]);
  return crypto.subtle.deriveKey(
    {
      name: 'HKDF',
      hash: 'SHA-256',
      salt: toArrayBuffer(prfSalt),
      info: toArrayBuffer(textEnc.encode(`server-hub-wrap-v1|${identityId}|${credentialId}`)),
    },
    ikm,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt'],
  );
}

export async function encryptSSHPrivateKey(
  identityId: string,
  plaintextPem: Uint8Array,
): Promise<{ dek: Uint8Array; ciphertext: Uint8Array; nonce: Uint8Array }> {
  const dek = randomBytes(32);
  const nonce = randomBytes(12);
  const aesKey = await crypto.subtle.importKey('raw', toArrayBuffer(dek), 'AES-GCM', false, [
    'encrypt',
  ]);
  const encrypted = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv: toArrayBuffer(nonce), additionalData: identityKeyAAD(identityId) },
    aesKey,
    toArrayBuffer(plaintextPem),
  );
  return {
    dek,
    ciphertext: new Uint8Array(encrypted),
    nonce,
  };
}

export async function decryptSSHPrivateKey(
  identityId: string,
  ciphertext: Uint8Array,
  nonce: Uint8Array,
  dek: Uint8Array,
): Promise<Uint8Array> {
  if (nonce.byteLength !== 12) {
    throw new Error('Invalid SSH identity nonce length');
  }
  if (dek.byteLength !== 32) {
    throw new Error('Invalid DEK length');
  }
  const aesKey = await crypto.subtle.importKey('raw', toArrayBuffer(dek), 'AES-GCM', false, [
    'decrypt',
  ]);
  const decrypted = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: toArrayBuffer(nonce), additionalData: identityKeyAAD(identityId) },
    aesKey,
    toArrayBuffer(ciphertext),
  );
  return new Uint8Array(decrypted);
}

export async function wrapDEK(
  dek: Uint8Array,
  prfOutput: Uint8Array,
  prfSalt: Uint8Array,
  identityId: string,
  credentialId: string,
): Promise<{ wrappedDek: Uint8Array; wrapNonce: Uint8Array; kdfParams: string }> {
  if (dek.byteLength !== 32) {
    throw new Error('DEK must be 32 bytes');
  }
  if (prfSalt.byteLength !== 32) {
    throw new Error('PRF salt must be 32 bytes');
  }
  const kek = await deriveKEK(prfOutput, prfSalt, identityId, credentialId);
  const wrapNonce = randomBytes(12);
  const wrapped = await crypto.subtle.encrypt(
    {
      name: 'AES-GCM',
      iv: toArrayBuffer(wrapNonce),
      additionalData: dekWrapAAD(identityId, credentialId),
    },
    kek,
    toArrayBuffer(dek),
  );
  return {
    wrappedDek: new Uint8Array(wrapped),
    wrapNonce,
    kdfParams: IDENTITY_KDF_PARAMS,
  };
}

export async function unwrapDEK(
  wrappedDek: Uint8Array,
  wrapNonce: Uint8Array,
  prfOutput: Uint8Array,
  prfSalt: Uint8Array,
  identityId: string,
  credentialId: string,
): Promise<Uint8Array> {
  if (wrapNonce.byteLength !== 12) {
    throw new Error('Invalid wrap nonce length');
  }
  if (wrappedDek.byteLength !== 48) {
    throw new Error('Invalid wrapped DEK length');
  }
  const kek = await deriveKEK(prfOutput, prfSalt, identityId, credentialId);
  const unwrapped = await crypto.subtle.decrypt(
    {
      name: 'AES-GCM',
      iv: toArrayBuffer(wrapNonce),
      additionalData: dekWrapAAD(identityId, credentialId),
    },
    kek,
    toArrayBuffer(wrappedDek),
  );
  return new Uint8Array(unwrapped);
}

export function serializeEncryptedBackup(
  rpId: string,
  identity: EncryptedIdentityPayload,
  wrappers: EncryptedWrapperPayload[],
): string {
  const backup: EncryptedIdentityBackupV1 = {
    format: 'server-hub-ssh-identity-backup',
    version: 1,
    rp_id: rpId,
    identity: {
      id: identity.id,
      version: identity.version,
      key_type: identity.key_type,
      ciphertext: identity.ciphertext,
      nonce: identity.nonce,
    },
    wrappers: wrappers.map((w) => ({
      credential_id: w.credential_id,
      prf_salt: w.prf_salt,
      wrapped_dek: w.wrapped_dek,
      wrap_nonce: w.wrap_nonce,
      kdf_params: w.kdf_params,
    })),
    exported_at: new Date().toISOString(),
  };
  return JSON.stringify(backup, null, 2);
}

export function parseEncryptedBackup(rawJson: string): EncryptedIdentityBackupV1 {
  const parsed = JSON.parse(rawJson) as Partial<EncryptedIdentityBackupV1>;
  if (parsed.format !== 'server-hub-ssh-identity-backup' || parsed.version !== 1) {
    throw new Error('Invalid backup format or version');
  }
  if (
    !parsed.identity ||
    typeof parsed.identity.id !== 'string' ||
    typeof parsed.identity.ciphertext !== 'string' ||
    typeof parsed.identity.nonce !== 'string'
  ) {
    throw new Error('Backup missing encrypted identity fields');
  }
  if (!Array.isArray(parsed.wrappers) || parsed.wrappers.length === 0) {
    throw new Error('Backup contains no Passkey wrapper records');
  }
  return parsed as EncryptedIdentityBackupV1;
}
