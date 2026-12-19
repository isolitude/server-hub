import assert from 'node:assert/strict';
import { execFileSync, spawn } from 'node:child_process';
import fs from 'node:fs';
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
const relayBinPath = path.join(repoRoot, 'bin', 'poc-relay');

const PASSPHRASE = 'test-pass-123';
const NODE_ID = 'poc-node-01';

function loadWasmSSH() {
  const readyPromise = new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      reject(new Error('Timed out waiting for ServerHubSSH in Node runtime'));
    }, 10_000);
    globalThis.__onServerHubSSHReady = (api) => {
      clearTimeout(timer);
      delete globalThis.__onServerHubSSHReady;
      resolve(api);
    };
  });

  const runtimeCode = fs.readFileSync(wasmExecPath, 'utf8');
  vm.runInThisContext(runtimeCode, { filename: wasmExecPath });

  const wasmBytes = fs.readFileSync(wasmPath);
  const go = new globalThis.Go();
  return WebAssembly.instantiate(wasmBytes, go.importObject).then(({ instance }) => {
    void go.run(instance);
    return readyPromise;
  });
}

function startRelay(args) {
  return new Promise((resolve, reject) => {
    const proc = spawn(relayBinPath, args, { stdio: ['ignore', 'pipe', 'pipe'] });
    let stderr = '';
    proc.stderr.on('data', (chunk) => {
      stderr += chunk.toString();
    });
    const rl = readline.createInterface({ input: proc.stdout });
    const timer = setTimeout(() => {
      proc.kill('SIGTERM');
      reject(new Error(`poc-relay failed to emit ready JSON. stderr=${stderr}`));
    }, 10_000);

    rl.once('line', (line) => {
      clearTimeout(timer);
      try {
        resolve({ proc, info: JSON.parse(line) });
      } catch (err) {
        proc.kill('SIGTERM');
        reject(new Error(`Invalid ready JSON from poc-relay: ${line} (${err})`));
      }
    });

    proc.once('exit', (code) => {
      clearTimeout(timer);
      reject(new Error(`poc-relay exited early with code ${code}. stderr=${stderr}`));
    });
  });
}

async function waitForOutput(getter, substring, timeoutMs = 5000) {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    if (getter().includes(substring)) {
      return;
    }
    await new Promise((r) => setTimeout(r, 25));
  }
  throw new Error(`Timed out waiting for ${JSON.stringify(substring)}; output=${JSON.stringify(getter())}`);
}

async function main() {
  assert.ok(fs.existsSync(wasmExecPath), `Missing ${wasmExecPath}`);
  assert.ok(fs.existsSync(wasmPath), `Missing ${wasmPath}`);
  assert.ok(fs.existsSync(relayBinPath), `Missing ${relayBinPath}`);
  assert.equal(typeof globalThis.WebSocket, 'function', 'Node 24 global WebSocket is required');

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'server-hub-wasm-e2e-'));
  let relayProc = null;
  let exitCode = 0;

  try {
    const keyPath = path.join(tmpDir, 'id_ed25519');
    execFileSync('ssh-keygen', ['-q', '-t', 'ed25519', '-N', PASSPHRASE, '-C', 'wasm-e2e', '-f', keyPath]);
    const privateKeyPem = fs.readFileSync(keyPath, 'utf8');
    const pubKeyPath = `${keyPath}.pub`;

    const { proc, info } = await startRelay([
      '--listen',
      '127.0.0.1:0',
      '--mock-sshd',
      '--mock-authorized-key',
      pubKeyPath,
      '--enable-tamper-test',
      '--allow-empty-origin',
      '--print-ready-json',
    ]);
    relayProc = proc;

    console.log('Loaded poc-relay:', info);
    const api = await loadWasmSSH();
    console.log('Loaded ServerHubSSH version:', api.version);

    // 1. First connect rejected -> must reject with HOST_KEY_REJECTED and matching fingerprint.
    let seenFp = '';
    await assert.rejects(
      () =>
        api.connect({
          wsUrl: info.wsUrl,
          nodeId: NODE_ID,
          username: 'mock',
          privateKeyPem,
          passphrase: PASSPHRASE,
          cols: 80,
          rows: 24,
          onVerifyHostKey: async (hk) => {
            seenFp = hk.fingerprint;
            assert.equal(hk.nodeId, NODE_ID);
            assert.equal(hk.keyType, 'ssh-ed25519');
            return false;
          },
        }),
      (err) => err?.code === 'HOST_KEY_REJECTED',
    );
    assert.equal(seenFp, info.mockFingerprint);
    console.log('PASS 1/6: First connect rejection verified');

    // 2. First connect accepted + Chinese UTF-8 echo + resize(120, 40) + close.
    const decoder = new TextDecoder('utf-8');
    let stdout = '';
    let closedReason = null;
    const conn = await api.connect({
      wsUrl: info.wsUrl,
      nodeId: NODE_ID,
      username: 'mock',
      privateKeyPem,
      passphrase: PASSPHRASE,
      cols: 80,
      rows: 24,
      onVerifyHostKey: async (hk) => hk.fingerprint === info.mockFingerprint,
      onData: (chunk) => {
        stdout += decoder.decode(chunk, { stream: true });
      },
      onClose: (reason) => {
        closedReason = reason;
      },
    });
    assert.equal(conn.hostKey.fingerprint, info.mockFingerprint);
    await waitForOutput(() => stdout, 'mock-sshd (primary) ready');
    assert.ok(
      stdout.includes('\x1b]0;mock@mock-sshd: ~\x07'),
      `Expected initial OSC 0 title in output; output=${JSON.stringify(stdout)}`,
    );

    const expectedChinese = '你好世界，中文输入法测试';
    await api.write(
      conn.sessionId,
      new TextEncoder().encode('你好世界X\x7f，中文输入法测试\r'),
    );
    await waitForOutput(() => stdout, `${expectedChinese}\r\n$ `);
    assert.ok(
      !stdout.includes('你好世界X，中文输入法测试'),
      `Backspace should have removed X before CR execution; output=${JSON.stringify(stdout)}`,
    );

    // Test cursor navigation: Left (\x1b[D), mid-line insert ('X'), Home (\x1b[H), insert ('>'), End (\x1b[F), insert ('!').
    await api.write(
      conn.sessionId,
      new TextEncoder().encode('abc\x1b[DX\x1b[H>\x1b[F!\r'),
    );
    await waitForOutput(() => stdout, '>abXc!\r\n$ ');

    // Resize should update remote PTY silently (no [RESIZE ...] spam), verifiable via `size` command.
    await api.resize(conn.sessionId, 120, 40);
    await api.resize(conn.sessionId, 120, 40);
    await new Promise((r) => setTimeout(r, 100));
    assert.ok(
      !stdout.includes('[RESIZE 120x40]'),
      `window-change must not print [RESIZE ...] spam; output=${JSON.stringify(stdout)}`,
    );
    await api.write(conn.sessionId, new TextEncoder().encode('size\r'));
    await waitForOutput(() => stdout, '120x40\r\n$ ');

    // Stateful cd updates cwd and emits new OSC 0 title matching `user@host: ~/.ssh`.
    await api.write(conn.sessionId, new TextEncoder().encode('cd ~/.ssh\r'));
    await waitForOutput(() => stdout, '\x1b]0;mock@mock-sshd: ~/.ssh\x07');
    await api.write(conn.sessionId, new TextEncoder().encode('pwd\r'));
    await waitForOutput(() => stdout, '/home/mock/.ssh\r\n$ ');

    await api.close(conn.sessionId);
    await new Promise((r) => setTimeout(r, 150));
    assert.ok(closedReason !== null, 'onClose should fire after close()');
    console.log('PASS 2/6: First connect + CR Enter + Backspace + Cursor Nav + UTF-8 + silent Resize(120x40) + OSC Title(cd) + Close verified');

    // 3. Pinned connect must NOT invoke onVerifyHostKey.
    let promptCalledOnPinned = false;
    const pinnedHostKey = {
      nodeId: conn.hostKey.nodeId,
      keyType: conn.hostKey.keyType,
      fingerprint: conn.hostKey.fingerprint,
      publicKeyBase64: conn.hostKey.publicKeyBase64,
    };
    const connPinned = await api.connect({
      wsUrl: info.wsUrl,
      nodeId: NODE_ID,
      username: 'mock',
      privateKeyPem,
      passphrase: PASSPHRASE,
      pinnedHostKey,
      onVerifyHostKey: async () => {
        promptCalledOnPinned = true;
        return true;
      },
    });
    assert.equal(promptCalledOnPinned, false, 'onVerifyHostKey must not be called when pinned key matches');
    await api.close(connPinned.sessionId);
    console.log('PASS 3/6: Pinned connect bypassed prompt cleanly');

    // 4. Host Key tamper rejection on /ws-tamper before auth, without calling onVerifyHostKey.
    let promptCalledOnTamper = false;
    await assert.rejects(
      () =>
        api.connect({
          wsUrl: info.tamperWsUrl,
          nodeId: NODE_ID,
          username: 'mock',
          privateKeyPem,
          passphrase: PASSPHRASE,
          pinnedHostKey,
          onVerifyHostKey: async () => {
            promptCalledOnTamper = true;
            return true;
          },
        }),
      (err) => {
        assert.equal(err?.code, 'HOST_KEY_MISMATCH');
        assert.equal(err.details?.nodeId, NODE_ID);
        assert.equal(err.details?.expectedFingerprint, info.mockFingerprint);
        assert.equal(err.details?.actualFingerprint, info.tamperFingerprint);
        assert.notEqual(err.details?.expectedFingerprint, err.details?.actualFingerprint);
        return true;
      },
    );
    assert.equal(promptCalledOnTamper, false, 'onVerifyHostKey must not be called on host key mismatch');
    console.log('PASS 4/6: Host Key tamper rejected before auth');

    // 5. Device challenge signing via WASM returns SSH wire-formatted signature (ssh-ed25519 + 64-byte blob).
    const { signature } = await api.signChallenge({
      devicePrivateKeyPem: privateKeyPem,
      passphrase: PASSPHRASE,
      challenge: {
        node_id: NODE_ID,
        purpose: 'agent_tunnel',
        session_id: 'sess-e2e-01',
        challenge: 'cmFuZG9tLW5vbmNlLTMyLWJ5dGVz',
        exp: Math.floor(Date.now() / 1000) + 15,
      },
    });
    assert.equal(typeof signature, 'string');
    const sigBytes = Buffer.from(signature, 'base64');
    assert.ok(sigBytes.length > 8, `SSH wire signature too short: ${sigBytes.length}`);
    const algoLen = sigBytes.readUInt32BE(0);
    const algo = sigBytes.subarray(4, 4 + algoLen).toString('utf8');
    const blobLen = sigBytes.readUInt32BE(4 + algoLen);
    assert.equal(algo, 'ssh-ed25519', `Expected ssh-ed25519 signature format, got ${algo}`);
    assert.equal(blobLen, 64, `Expected 64-byte Ed25519 signature blob, got ${blobLen}`);
    assert.equal(sigBytes.length, 4 + algoLen + 4 + blobLen);
    console.log('PASS 5/6: WASM signChallenge returned valid SSH wire-formatted ssh-ed25519 signature');

    // 6. openSibling opens a second independent shell channel on the same authenticated SSH connection.
    const dec1 = new TextDecoder('utf-8');
    const dec2 = new TextDecoder('utf-8');
    let out1 = '';
    let out2 = '';
    let tab1Closed = null;
    let tab2Closed = null;

    const tab1 = await api.connect({
      wsUrl: info.wsUrl,
      nodeId: NODE_ID,
      username: 'mock',
      privateKeyPem,
      passphrase: PASSPHRASE,
      pinnedHostKey,
      onData: (chunk) => {
        out1 += dec1.decode(chunk, { stream: true });
      },
      onClose: (reason) => {
        tab1Closed = reason;
      },
    });
    await waitForOutput(() => out1, 'mock-sshd (primary) ready');

    const tab2 = await api.openSibling(tab1.sessionId, {
      cols: 100,
      rows: 30,
      onData: (chunk) => {
        out2 += dec2.decode(chunk, { stream: true });
      },
      onClose: (reason) => {
        tab2Closed = reason;
      },
    });
    assert.notEqual(tab2.sessionId, tab1.sessionId);
    assert.equal(tab2.hostKey.fingerprint, info.mockFingerprint);
    await waitForOutput(() => out2, 'mock-sshd (primary) ready');

    await api.write(tab1.sessionId, new TextEncoder().encode('echo from-tab-1\r'));
    await api.write(tab2.sessionId, new TextEncoder().encode('echo from-tab-2\r'));
    await waitForOutput(() => out1, 'from-tab-1\r\n$ ');
    await waitForOutput(() => out2, 'from-tab-2\r\n$ ');
    assert.ok(!out1.includes('from-tab-2'), 'tab 1 must not receive tab 2 output');
    assert.ok(!out2.includes('from-tab-1'), 'tab 2 must not receive tab 1 output');

    await api.close(tab1.sessionId);
    await new Promise((r) => setTimeout(r, 150));
    assert.ok(tab1Closed !== null, 'tab 1 onClose should fire after close()');
    assert.equal(tab2Closed, null, 'tab 2 must remain open when tab 1 closes');

    await api.write(tab2.sessionId, new TextEncoder().encode('echo tab-2-still-alive\r'));
    await waitForOutput(() => out2, 'tab-2-still-alive\r\n$ ');

    await api.close(tab2.sessionId);
    await new Promise((r) => setTimeout(r, 150));
    assert.ok(tab2Closed !== null, 'tab 2 onClose should fire after close()');
    console.log('PASS 6/6: openSibling multi-terminal channel multiplexing verified');

    // 7. generateIdentityKey & derivePublicKey round-trip in WASM.
    const gen = await api.generateIdentityKey();
    assert.equal(gen.keyType, 'ssh-ed25519');
    assert.ok(gen.privateKeyPem instanceof Uint8Array && gen.privateKeyPem.byteLength > 100);
    assert.ok(gen.publicKey.startsWith('ssh-ed25519 '));
    assert.ok(gen.fingerprint.startsWith('SHA256:'));
    const derived = await api.derivePublicKey(gen.privateKeyPem);
    assert.equal(derived.keyType, gen.keyType);
    assert.equal(derived.publicKey, gen.publicKey);
    assert.equal(derived.fingerprint, gen.fingerprint);
    gen.privateKeyPem.fill(0);
    console.log('PASS 7/7: WASM generateIdentityKey & derivePublicKey verified');

    console.log('ALL 7 WASM E2E SCENARIOS PASSED');
  } catch (err) {
    exitCode = 1;
    console.error('WASM E2E FAILED:', err);
  } finally {
    if (relayProc) {
      relayProc.kill('SIGTERM');
    }
    fs.rmSync(tmpDir, { recursive: true, force: true });
    process.exit(exitCode);
  }
}

main().catch((err) => {
  console.error('WASM E2E FAILED:', err);
  process.exit(1);
});
