export interface PinnedHostKey {
  nodeId: string;
  keyType: string;
  fingerprint: string;
  publicKeyBase64: string;
}

export interface PinnedHostKeyRecord extends PinnedHostKey {
  verifiedAt: string;
  label?: string;
}

export interface HostKeyInfo extends PinnedHostKey {
  remoteAddr?: string;
}

export interface HostKeyMismatchDetails {
  nodeId: string;
  expectedKeyType: string;
  expectedFingerprint: string;
  actualKeyType: string;
  actualFingerprint: string;
}

export interface SSHError extends Error {
  code?:
    | 'HOST_KEY_MISMATCH'
    | 'HOST_KEY_REJECTED'
    | 'PASSPHRASE_REQUIRED'
    | 'DEVICE_KEY_REQUIRED'
    | 'TUNNEL_AUTH_DENIED'
    | 'RELAY_ERROR'
    | 'AUTH_FAILED'
    | 'CONNECT_FAILED';
  details?: HostKeyMismatchDetails;
}

export interface ConnectOptions {
  wsUrl: string;
  nodeId: string;
  username: string;
  privateKeyPem: string | Uint8Array;
  passphrase?: string | Uint8Array;
  relayTicket?: string;
  expectedMode?: 'direct_tcp' | 'agent_tunnel';
  devicePrivateKeyPem?: string | Uint8Array;
  devicePassphrase?: string | Uint8Array;
  allowLoginKeyAsGate?: boolean;
  cols?: number;
  rows?: number;
  term?: string;
  serverAliveIntervalSec?: number;
  serverAliveCountMax?: number;
  pinnedHostKey?: PinnedHostKey | null;
  onVerifyHostKey?: (info: HostKeyInfo) => Promise<boolean>;
  onData?: (chunk: Uint8Array) => void;
  onClose?: (reason: string) => void;
}

export interface ConnectResult {
  sessionId: string;
  hostKey: HostKeyInfo;
}

export interface OpenSiblingOptions {
  cols?: number;
  rows?: number;
  term?: string;
  onData?: (chunk: Uint8Array) => void;
  onClose?: (reason: string) => void;
}

export interface TunnelAuthChallenge {
  node_id: string;
  purpose: string;
  session_id: string;
  challenge: string;
  exp: number;
}

export interface SignChallengeOptions {
  devicePrivateKeyPem: string | Uint8Array;
  passphrase?: string | Uint8Array;
  challenge: TunnelAuthChallenge;
}

export interface GeneratedIdentityKey {
  privateKeyPem: Uint8Array;
  keyType: string;
  publicKey: string;
  fingerprint: string;
}

export interface DerivedPublicKey {
  keyType: string;
  publicKey: string;
  fingerprint: string;
}

export interface ServerHubSSHAPI {
  version: string;
  connect: (opts: ConnectOptions) => Promise<ConnectResult>;
  openSibling: (sessionId: string, opts?: OpenSiblingOptions) => Promise<ConnectResult>;
  write: (sessionId: string, data: Uint8Array | string) => Promise<void>;
  resize: (sessionId: string, cols: number, rows: number) => Promise<void>;
  close: (sessionId: string) => Promise<void>;
  signChallenge: (opts: SignChallengeOptions) => Promise<{ signature: string }>;
  generateIdentityKey: () => Promise<GeneratedIdentityKey>;
  derivePublicKey: (
    privateKeyPem: Uint8Array | string,
    passphrase?: Uint8Array | string,
  ) => Promise<DerivedPublicKey>;
}

declare global {
  interface Window {
    Go?: new () => {
      importObject: WebAssembly.Imports;
      run: (instance: WebAssembly.Instance) => Promise<void>;
    };
    ServerHubSSH?: ServerHubSSHAPI;
    __onServerHubSSHReady?: (api: ServerHubSSHAPI) => void;
  }
}
