import assert from 'node:assert/strict';
import { execFileSync, spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import readline from 'node:readline';
import vm from 'node:vm';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const repoRoot = path.resolve(__dirname, '..', '..');
const wasmExecPath = path.join(repoRoot, 'web-terminal', 'public', 'wasm_exec.js');
const wasmPath = path.join(repoRoot, 'web-terminal', 'public', 'ssh.wasm');
const hubBin = path.join(repoRoot, 'bin', 'server-hub');
const agentBin = path.join(repoRoot, 'bin', 'server-hub-agent');
const relayBin = path.join(repoRoot, 'bin', 'poc-relay');

const TERM_ORIGIN = 'https://ssh.example.com';
const TERM_RPID = 'ssh.example.com';

const b64url = (buf) => Buffer.from(buf).toString('base64url');

// Minimal canonical CBOR encoder for WebAuthn COSE key & attestationObject in E2E testing.
function cborHead(major, value) {
  const n = BigInt(value);
  const m = major << 5;
  if (n < 24n) return Buffer.from([m | Number(n)]);
  if (n < 0x100n) return Buffer.from([m | 24, Number(n)]);
  if (n < 0x10000n) {
    const b = Buffer.alloc(3);
    b[0] = m | 25;
    b.writeUInt16BE(Number(n), 1);
    return b;
  }
  const b = Buffer.alloc(5);
  b[0] = m | 26;
  b.writeUInt32BE(Number(n), 1);
  return b;
}

function cborEncode(val) {
  if (typeof val === 'number' || typeof val === 'bigint') {
    const n = BigInt(val);
    return n >= 0n ? cborHead(0, n) : cborHead(1, -1n - n);
  }
  if (Buffer.isBuffer(val) || val instanceof Uint8Array) {
    return Buffer.concat([cborHead(2, val.length), Buffer.from(val)]);
  }
  if (typeof val === 'string') {
    const buf = Buffer.from(val, 'utf8');
    return Buffer.concat([cborHead(3, buf.length), buf]);
  }
  if (val instanceof Map) {
    const parts = [cborHead(5, val.size)];
    for (const [k, v] of val.entries()) {
      parts.push(cborEncode(k), cborEncode(v));
    }
    return Buffer.concat(parts);
  }
  throw new Error(`unsupported cbor value: ${typeof val}`);
}

function createSyntheticES256Passkey() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const jwk = publicKey.export({ format: 'jwk' });
  const x = Buffer.from(jwk.x, 'base64url');
  const y = Buffer.from(jwk.y, 'base64url');
  const rawCredId = crypto.randomBytes(32);
  const credId = b64url(rawCredId);
  let signCount = 0;

  const coseKey = new Map([
    [1, 2],
    [3, -7],
    [-1, 1],
    [-2, x],
    [-3, y],
  ]);

  return {
    credId,
    attestation(challenge) {
      const rpHash = crypto.createHash('sha256').update(TERM_RPID).digest();
      const flags = Buffer.from([0x01 | 0x04 | 0x40 | 0x80]); // UP|UV|AT|ED (test trailing PRF ext)
      const sc = Buffer.alloc(4);
      sc.writeUInt32BE(signCount);
      const aaguid = Buffer.alloc(16);
      const lenBuf = Buffer.alloc(2);
      lenBuf.writeUInt16BE(rawCredId.length);
      const ext = cborEncode(new Map([['prf', new Map([['enabled', 1]])]]));
      const authData = Buffer.concat([rpHash, flags, sc, aaguid, lenBuf, rawCredId, cborEncode(coseKey), ext]);
      const attObj = cborEncode(new Map([['fmt', 'none'], ['attStmt', new Map()], ['authData', authData]]));
      const cd = Buffer.from(JSON.stringify({ type: 'webauthn.create', challenge, origin: TERM_ORIGIN }));
      return {
        credential_id: credId,
        client_data_json: b64url(cd),
        attestation_object: b64url(attObj),
        transports: ['internal'],
        label: 'E2E Passkey',
      };
    },
    assertion(challenge) {
      signCount += 1;
      const rpHash = crypto.createHash('sha256').update(TERM_RPID).digest();
      const flags = Buffer.from([0x01 | 0x04]);
      const sc = Buffer.alloc(4);
      sc.writeUInt32BE(signCount);
      const authData = Buffer.concat([rpHash, flags, sc]);
      const cd = Buffer.from(JSON.stringify({ type: 'webauthn.get', challenge, origin: TERM_ORIGIN }));
      const cdHash = crypto.createHash('sha256').update(cd).digest();
      const signed = Buffer.concat([authData, cdHash]);
      const sig = crypto.sign('sha256', signed, privateKey);
      return {
        credential_id: credId,
        client_data_json: b64url(cd),
        authenticator_data: b64url(authData),
        signature: b64url(sig),
      };
    },
  };
}

async function encryptIdentityTwoLayer(identityId, credId, pemBytes, prfOutput) {
  const enc = new TextEncoder();
  const dek = crypto.randomBytes(32);
  const nonce = crypto.randomBytes(12);
  const dekKey = await crypto.subtle.importKey('raw', dek, 'AES-GCM', false, ['encrypt']);
  const ct = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv: nonce, additionalData: enc.encode(`server-hub-ssh-identity:v1:${identityId}:ssh_private_key`) },
    dekKey,
    pemBytes,
  );
  const prfSalt = crypto.randomBytes(32);
  const ikm = await crypto.subtle.importKey('raw', prfOutput, 'HKDF', false, ['deriveKey']);
  const kek = await crypto.subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt: prfSalt, info: enc.encode(`server-hub-wrap-v1|${identityId}|${credId}`) },
    ikm,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt'],
  );
  const wrapNonce = crypto.randomBytes(12);
  const wrappedDek = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv: wrapNonce, additionalData: enc.encode(`server-hub-ssh-identity:v1:${identityId}:dek_wrap:${credId}`) },
    kek,
    dek,
  );
  return {
    identity: { id: identityId, version: 1, key_type: 'ssh-ed25519', ciphertext: b64url(new Uint8Array(ct)), nonce: b64url(nonce) },
    wrapper: {
      credential_id: credId,
      prf_salt: b64url(prfSalt),
      wrapped_dek: b64url(new Uint8Array(wrappedDek)),
      wrap_nonce: b64url(wrapNonce),
      kdf_params: JSON.stringify({ alg: 'HKDF-SHA-256', wrap: 'AES-256-GCM' }),
    },
  };
}

async function decryptIdentityTwoLayer(bundle, credId, prfOutput) {
  const enc = new TextEncoder();
  const wr = bundle.wrappers.find((w) => w.credential_id === credId);
  assert.ok(wr, 'wrapper missing for credential');
  const ikm = await crypto.subtle.importKey('raw', prfOutput, 'HKDF', false, ['deriveKey']);
  const kek = await crypto.subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt: Buffer.from(wr.prf_salt, 'base64url'), info: enc.encode(`server-hub-wrap-v1|${bundle.identity.id}|${credId}`) },
    ikm,
    { name: 'AES-GCM', length: 256 },
    false,
    ['decrypt'],
  );
  const dek = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: Buffer.from(wr.wrap_nonce, 'base64url'), additionalData: enc.encode(`server-hub-ssh-identity:v1:${bundle.identity.id}:dek_wrap:${credId}`) },
    kek,
    Buffer.from(wr.wrapped_dek, 'base64url'),
  );
  const dekKey = await crypto.subtle.importKey('raw', dek, 'AES-GCM', false, ['decrypt']);
  const pem = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: Buffer.from(bundle.identity.nonce, 'base64url'), additionalData: enc.encode(`server-hub-ssh-identity:v1:${bundle.identity.id}:ssh_private_key`) },
    dekKey,
    Buffer.from(bundle.identity.ciphertext, 'base64url'),
  );
  return new Uint8Array(pem);
}

function getFreePort() {
  return new Promise((resolve, reject) => {
    const s = net.createServer();
    s.listen(0, '127.0.0.1', () => {
      const addr = s.address();
      s.close(() => resolve(addr.port));
    });
    s.on('error', reject);
  });
}

async function waitHealth(url, timeoutMs = 5000) {
  const dl = Date.now() + timeoutMs;
  while (Date.now() < dl) {
    try {
      const r = await fetch(url);
      if (r.ok) return;
    } catch {
      // retry
    }
    await new Promise((r) => setTimeout(r, 50));
  }
  throw new Error(`Timed out waiting for ${url}`);
}

async function waitForOutput(getter, sub, timeoutMs = 5000) {
  const dl = Date.now() + timeoutMs;
  while (Date.now() < dl) {
    if (getter().includes(sub)) return;
    await new Promise((r) => setTimeout(r, 25));
  }
  throw new Error(`Timed out waiting for ${JSON.stringify(sub)}; got=${JSON.stringify(getter())}`);
}

function loadWasmSSH() {
  const ready = new Promise((resolve, reject) => {
    const t = setTimeout(() => reject(new Error('WASM load timeout')), 10_000);
    globalThis.__onServerHubSSHReady = (api) => {
      clearTimeout(t);
      delete globalThis.__onServerHubSSHReady;
      resolve(api);
    };
  });
  vm.runInThisContext(fs.readFileSync(wasmExecPath, 'utf8'), { filename: wasmExecPath });
  const go = new globalThis.Go();
  return WebAssembly.instantiate(fs.readFileSync(wasmPath), go.importObject).then(({ instance }) => {
    void go.run(instance);
    return ready;
  });
}

const OrigWebSocket = globalThis.WebSocket;
globalThis.WebSocket = class extends OrigWebSocket {
  constructor(url, protocols) {
    if (url.includes('/api/relay/ws')) {
      super(url, { headers: { Origin: TERM_ORIGIN } });
    } else {
      super(url, protocols);
    }
  }
};

async function main() {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'server-hub-stage4-e2e-'));
  const procs = [];
  let exitCode = 0;

  try {
    const api = await loadWasmSSH();

    // Generate Passkey SSH identity inside WASM + separate custom local login key.
    const identityGen = await api.generateIdentityKey();
    const customUserKeyPath = path.join(tmpDir, 'custom_user_ed25519');
    execFileSync('ssh-keygen', ['-q', '-t', 'ed25519', '-N', '', '-C', 'custom', '-f', customUserKeyPath]);
    const customUserPEM = fs.readFileSync(customUserKeyPath, 'utf8');
    const customUserPub = fs.readFileSync(`${customUserKeyPath}.pub`, 'utf8').trim();

    // Allow BOTH the Passkey identity pubkey and the custom login pubkey in mock-sshd authorized_keys.
    const mockAuthKeys = path.join(tmpDir, 'mock_authorized_keys');
    fs.writeFileSync(mockAuthKeys, `${identityGen.publicKey}\n${customUserPub}\n`);

    const relayProc = spawn(relayBin, [
      '--listen', '127.0.0.1:0',
      '--mock-sshd',
      '--mock-authorized-key', mockAuthKeys,
      '--print-ready-json',
    ], { stdio: ['ignore', 'pipe', 'pipe'] });
    procs.push(relayProc);
    const mockInfo = await new Promise((resolve, reject) => {
      const rl = readline.createInterface({ input: relayProc.stdout });
      const t = setTimeout(() => reject(new Error('mock-sshd ready timeout')), 5000);
      rl.once('line', (line) => { clearTimeout(t); resolve(JSON.parse(line)); });
    });
    const [sshHost, sshPort] = mockInfo.target.split(':');

    // Start real compiled server-hub.
    const hubPort = await getFreePort();
    const hubURL = `http://127.0.0.1:${hubPort}`;
    const hubDataDir = path.join(tmpDir, 'hub-data');
    const hubProc = spawn(hubBin, [
      '--listen', `127.0.0.1:${hubPort}`,
      '--data-dir', hubDataDir,
      '--terminal-url', TERM_ORIGIN,
      '--dev-insecure-cookies',
      '--allow-direct-tcp-loopback',
    ], { stdio: ['ignore', 'ignore', 'pipe'] });
    procs.push(hubProc);
    await waitHealth(`${hubURL}/healthz`);

    // Bootstrap Hub admin using real Passkey ES256 attestation + two-layer encrypted WASM identity!
    const passkey = createSyntheticES256Passkey();
    const prfOutput = crypto.randomBytes(32);
    const secret = fs.readFileSync(path.join(hubDataDir, 'bootstrap.secret'), 'utf8').trim();
    const beginRes = await fetch(`${hubURL}/api/auth/bootstrap/begin`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ bootstrap_secret: secret, username: 'admin', password: 'StrongPassword123!' }),
    });
    assert.equal(beginRes.status, 200);
    const begin = await beginRes.json();

    const encrypted = await encryptIdentityTwoLayer(
      crypto.randomUUID(),
      passkey.credId,
      identityGen.privateKeyPem,
      prfOutput,
    );
    const compRes = await fetch(`${hubURL}/api/auth/bootstrap/complete-passkey`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: TERM_ORIGIN },
      body: JSON.stringify({
        pending_id: begin.pending_id,
        attestation: passkey.attestation(begin.challenge),
        identity: encrypted.identity,
        wrapper: encrypted.wrapper,
      }),
    });
    assert.equal(compRes.status, 200);
    const comp = await compRes.json();
    assert.equal(comp.recovery_codes.length, 8);

    // Exchange code for Dashboard HttpOnly session cookie.
    const exRes = await fetch(`${hubURL}/api/auth/session/exchange`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ exchange_code: comp.exchange_code }),
    });
    assert.equal(exRes.status, 200);
    const sessionCookie = exRes.headers.getSetCookie()[0].split(';')[0];

    // Missing Origin on terminal CORS endpoint must be rejected (P1-8).
    const noOriginRes = await fetch(`${hubURL}/api/terminal/auth/begin`, { method: 'POST' });
    assert.equal(noOriginRes.status, 403, 'expected 403 when Origin header is missing');

    // Authenticate terminal independently via Passkey assertion -> Bearer token.
    const taBegin = await (await fetch(`${hubURL}/api/terminal/auth/begin`, {
      method: 'POST', headers: { Origin: TERM_ORIGIN },
    })).json();
    const taCompRes = await fetch(`${hubURL}/api/terminal/auth/complete`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: TERM_ORIGIN },
      body: JSON.stringify({ challenge_id: taBegin.challenge_id, assertion: passkey.assertion(taBegin.challenge) }),
    });
    assert.equal(taCompRes.status, 200);
    const { terminal_token: termToken } = await taCompRes.json();

    // Fetch encrypted identity bundle & decrypt locally with PRF output.
    const bundleRes = await fetch(`${hubURL}/api/identity/bundle`, {
      headers: { Origin: TERM_ORIGIN, Authorization: `Bearer ${termToken}` },
    });
    assert.equal(bundleRes.status, 200);
    const bundle = await bundleRes.json();
    const unlockedIdentityPem = await decryptIdentityTwoLayer(bundle, passkey.credId, prfOutput);
    const derived = await api.derivePublicKey(unlockedIdentityPem);
    assert.equal(derived.fingerprint, identityGen.fingerprint);

    // Register real compiled server-hub-agent with Passkey identity pubkey in authorized_devices.pub.
    const tokRes = await fetch(`${hubURL}/api/nodes/registration-tokens`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Cookie: sessionCookie },
      body: JSON.stringify({ name: 'wasm-stage4-node', group_name: 'nas' }),
    });
    const { token: regToken } = await tokRes.json();
    const agentCfgPath = path.join(tmpDir, 'agent.yaml');
    execFileSync(agentBin, ['register', '--hub', hubURL, '--config', agentCfgPath, '--plugins', 'sys', '--allow-insecure-http', '--token-stdin'], { input: regToken });

    const authDevPath = path.join(tmpDir, 'authorized_devices.pub');
    fs.writeFileSync(authDevPath, `${identityGen.publicKey}\n`);
    let agCfg = fs.readFileSync(agentCfgPath, 'utf8');
    agCfg = agCfg.replace('enable_ssh_tunnel: false', 'enable_ssh_tunnel: true');
    agCfg = agCfg.replace(/ssh_local_addr:.*/, `ssh_local_addr: ${JSON.stringify(mockInfo.target)}`);
    agCfg += `\nauthorized_devices_path: ${JSON.stringify(authDevPath)}\n`;
    fs.writeFileSync(agentCfgPath, agCfg, { mode: 0o600 });

    const regState = JSON.parse(fs.readFileSync(path.join(tmpDir, 'registration.json'), 'utf8'));
    const nodeId = regState.node_id;
    const agentProc = spawn(agentBin, ['run', '--config', agentCfgPath, '--allow-insecure-http'], { stdio: ['ignore', 'ignore', 'pipe'] });
    procs.push(agentProc);

    let agentOnline = false;
    const dl = Date.now() + 5000;
    while (Date.now() < dl) {
      const nv = await (await fetch(`${hubURL}/api/nodes/${nodeId}`, { headers: { Cookie: sessionCookie } })).json();
      if (nv.status === 'online') {
        agentOnline = true;
        break;
      }
      await new Promise((r) => setTimeout(r, 50));
    }
    assert.ok(agentOnline, 'Agent failed to come online');

    const issuePasskeyTicket = async () => {
      const r = await fetch(`${hubURL}/api/relay/tickets`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Origin: TERM_ORIGIN, Authorization: `Bearer ${termToken}` },
        body: JSON.stringify({ node_id: nodeId }),
      });
      assert.equal(r.status, 200);
      return (await r.json()).ticket;
    };

    // 1. direct_tcp with Passkey-unlocked SSH identity key.
    await fetch(`${hubURL}/api/nodes/${nodeId}/ssh-config`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json', Cookie: sessionCookie },
      body: JSON.stringify({ ssh_mode: 'direct_tcp', ssh_target_host: sshHost, ssh_target_port: Number(sshPort) }),
    });
    const t1 = await issuePasskeyTicket();
    let out1 = '';
    const dec1 = new TextDecoder('utf-8');
    const s1 = await api.connect({
      wsUrl: `ws://127.0.0.1:${hubPort}/api/relay/ws`,
      nodeId,
      username: 'mock',
      privateKeyPem: new Uint8Array(unlockedIdentityPem),
      relayTicket: t1,
      allowLoginKeyAsGate: false,
      onVerifyHostKey: async (hk) => hk.fingerprint === mockInfo.mockFingerprint,
      onData: (chunk) => { out1 += dec1.decode(chunk, { stream: true }); },
    });
    await waitForOutput(() => out1, 'mock-sshd (primary) ready');
    await api.write(s1.sessionId, new TextEncoder().encode('echo direct_tcp-passkeyOK\r'));
    await waitForOutput(() => out1, 'direct_tcp-passkeyOK\r\n$ ');
    await api.close(s1.sessionId);
    console.log('PASS 1/4: direct_tcp via Passkey-unlocked SSH identity verified');

    // 2. agent_tunnel unified mode (Passkey identity as BOTH Gate Key and Login Key).
    await fetch(`${hubURL}/api/nodes/${nodeId}/ssh-config`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json', Cookie: sessionCookie },
      body: JSON.stringify({ ssh_mode: 'agent_tunnel' }),
    });
    const t2 = await issuePasskeyTicket();
    let out2 = '';
    const dec2 = new TextDecoder('utf-8');
    const s2 = await api.connect({
      wsUrl: `ws://127.0.0.1:${hubPort}/api/relay/ws`,
      nodeId,
      username: 'mock',
      privateKeyPem: new Uint8Array(unlockedIdentityPem),
      devicePrivateKeyPem: new Uint8Array(unlockedIdentityPem),
      relayTicket: t2,
      allowLoginKeyAsGate: false,
      onVerifyHostKey: async (hk) => hk.fingerprint === mockInfo.mockFingerprint,
      onData: (chunk) => { out2 += dec2.decode(chunk, { stream: true }); },
    });
    await waitForOutput(() => out2, 'mock-sshd (primary) ready');
    await api.write(s2.sessionId, new TextEncoder().encode('echo agent_tunnel-unifiedOK\r'));
    await waitForOutput(() => out2, 'agent_tunnel-unifiedOK\r\n$ ');
    await api.close(s2.sessionId);
    console.log('PASS 2/4: agent_tunnel unified Passkey identity verified');

    // 3. agent_tunnel strict separation (Passkey identity as mandatory Gate Key + custom local Login Key).
    const t3 = await issuePasskeyTicket();
    let out3 = '';
    const dec3 = new TextDecoder('utf-8');
    const s3 = await api.connect({
      wsUrl: `ws://127.0.0.1:${hubPort}/api/relay/ws`,
      nodeId,
      username: 'mock',
      privateKeyPem: customUserPEM,
      devicePrivateKeyPem: new Uint8Array(unlockedIdentityPem),
      relayTicket: t3,
      allowLoginKeyAsGate: false,
      onVerifyHostKey: async (hk) => hk.fingerprint === mockInfo.mockFingerprint,
      onData: (chunk) => { out3 += dec3.decode(chunk, { stream: true }); },
    });
    await waitForOutput(() => out3, 'mock-sshd (primary) ready');
    await api.write(s3.sessionId, new TextEncoder().encode('echo agent_tunnel-strictOK\r'));
    await waitForOutput(() => out3, 'agent_tunnel-strictOK\r\n$ ');
    await api.close(s3.sessionId);
    console.log('PASS 3/4: agent_tunnel strict mode (Passkey Gate Key + custom Login Key) verified');

    // 4. Emergency local key mode (no devicePrivateKeyPem, allowLoginKeyAsGate=false) MUST fail on agent_tunnel.
    const t4 = await issuePasskeyTicket();
    await assert.rejects(
      () => api.connect({
        wsUrl: `ws://127.0.0.1:${hubPort}/api/relay/ws`,
        nodeId,
        username: 'mock',
        privateKeyPem: new Uint8Array(unlockedIdentityPem),
        relayTicket: t4,
        expectedMode: 'agent_tunnel',
        allowLoginKeyAsGate: false,
        onVerifyHostKey: async (hk) => hk.fingerprint === mockInfo.mockFingerprint,
      }),
      (err) => err?.code === 'DEVICE_KEY_REQUIRED',
    );
    console.log('PASS 4/5: Emergency local mode strictly rejected on agent_tunnel (DEVICE_KEY_REQUIRED)');

    // 5. expectedMode: 'direct_tcp' MUST reject agent_tunnel challenge (P1-2).
    const t5 = await issuePasskeyTicket();
    await assert.rejects(
      () => api.connect({
        wsUrl: `ws://127.0.0.1:${hubPort}/api/relay/ws`,
        nodeId,
        username: 'mock',
        privateKeyPem: new Uint8Array(unlockedIdentityPem),
        devicePrivateKeyPem: new Uint8Array(unlockedIdentityPem),
        relayTicket: t5,
        expectedMode: 'direct_tcp',
        allowLoginKeyAsGate: false,
        onVerifyHostKey: async (hk) => hk.fingerprint === mockInfo.mockFingerprint,
      }),
      (err) => err?.code === 'TUNNEL_AUTH_DENIED',
    );
    console.log('PASS 5/5: expectedMode direct_tcp strictly rejected agent_tunnel challenge (TUNNEL_AUTH_DENIED)');

    identityGen.privateKeyPem.fill(0);
    unlockedIdentityPem.fill(0);
    console.log('ALL 5 STAGE 4 PASSKEY + WASM + HUB + AGENT E2E SCENARIOS PASSED');
  } catch (err) {
    exitCode = 1;
    console.error('STAGE 4 E2E FAILED:', err);
  } finally {
    for (const p of procs) {
      p.kill('SIGTERM');
    }
    fs.rmSync(tmpDir, { recursive: true, force: true });
    process.exit(exitCode);
  }
}

main().catch((err) => {
  console.error('STAGE 4 E2E FAILED:', err);
  process.exit(1);
});
