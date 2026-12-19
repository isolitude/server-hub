import { describe, expect, it } from 'vitest';
import {
  b64urlEncode,
  decryptSSHPrivateKey,
  encryptSSHPrivateKey,
  parseEncryptedBackup,
  randomBytes,
  serializeEncryptedBackup,
  unwrapDEK,
  wrapDEK,
} from './passkeyCrypto';

describe('passkeyCrypto two-layer encryption', () => {
  it('encrypts/decrypts SSH private key and supports multiple Passkey wrappers over one DEK', async () => {
    const identityId = 'id-test-001';
    const plaintext = new TextEncoder().encode('-----BEGIN OPENSSH PRIVATE KEY-----\nSECRET\n');
    const enc = await encryptSSHPrivateKey(identityId, plaintext);

    // Wrap DEK with Passkey #1 and Passkey #2
    const prf1 = randomBytes(32);
    const salt1 = randomBytes(32);
    const w1 = await wrapDEK(enc.dek, prf1, salt1, identityId, 'cred-1');

    const prf2 = randomBytes(32);
    const salt2 = randomBytes(32);
    const w2 = await wrapDEK(enc.dek, prf2, salt2, identityId, 'cred-2');

    // Both Passkeys unwrap the exact same DEK and recover the plaintext
    const dek1 = await unwrapDEK(w1.wrappedDek, w1.wrapNonce, prf1, salt1, identityId, 'cred-1');
    const dek2 = await unwrapDEK(w2.wrappedDek, w2.wrapNonce, prf2, salt2, identityId, 'cred-2');
    expect(dek1).toEqual(enc.dek);
    expect(dek2).toEqual(enc.dek);

    const recovered = await decryptSSHPrivateKey(identityId, enc.ciphertext, enc.nonce, dek2);
    expect(new TextDecoder().decode(recovered)).toBe(new TextDecoder().decode(plaintext));

    // Backup JSON round-trip preserves ciphertext + wrappers cleanly without plaintext
    const json = serializeEncryptedBackup(
      'ssh.example.com',
      {
        id: identityId,
        version: 1,
        key_type: 'ssh-ed25519',
        ciphertext: b64urlEncode(enc.ciphertext),
        nonce: b64urlEncode(enc.nonce),
      },
      [
        {
          credential_id: 'cred-1',
          prf_salt: b64urlEncode(salt1),
          wrapped_dek: b64urlEncode(w1.wrappedDek),
          wrap_nonce: b64urlEncode(w1.wrapNonce),
          kdf_params: w1.kdfParams,
        },
      ],
    );
    expect(json).not.toContain('BEGIN OPENSSH PRIVATE KEY');
    const parsed = parseEncryptedBackup(json);
    expect(parsed.identity.id).toBe(identityId);
    expect(parsed.wrappers).toHaveLength(1);
  });

  it('rejects tampered ciphertext, wrong AAD identity/credential, or wrong PRF output', async () => {
    const identityId = 'id-tamper-01';
    const plaintext = new TextEncoder().encode('private-key-material-0123456789');
    const enc = await encryptSSHPrivateKey(identityId, plaintext);
    const prf = randomBytes(32);
    const salt = randomBytes(32);
    const w = await wrapDEK(enc.dek, prf, salt, identityId, 'cred-a');

    // Wrong PRF output
    await expect(
      unwrapDEK(w.wrappedDek, w.wrapNonce, randomBytes(32), salt, identityId, 'cred-a'),
    ).rejects.toThrow();

    // Swapped credential ID (AAD mismatch)
    await expect(
      unwrapDEK(w.wrappedDek, w.wrapNonce, prf, salt, identityId, 'cred-b'),
    ).rejects.toThrow();

    // Swapped identity ID (AAD mismatch)
    await expect(
      decryptSSHPrivateKey('id-other', enc.ciphertext, enc.nonce, enc.dek),
    ).rejects.toThrow();

    // Tampered ciphertext byte
    const badCt = new Uint8Array(enc.ciphertext);
    badCt[0] ^= 0xff;
    await expect(decryptSSHPrivateKey(identityId, badCt, enc.nonce, enc.dek)).rejects.toThrow();
  });
});
