export type NodeSSHMode = 'direct_tcp' | 'agent_tunnel' | undefined;

export function isLocalKeyOnlyAllowed(nodeMode: NodeSSHMode): boolean {
  return nodeMode !== 'agent_tunnel';
}

export function isLocalKeyOnlyActive(nodeMode: NodeSSHMode, requestedLocalOnly: boolean): boolean {
  return isLocalKeyOnlyAllowed(nodeMode) && requestedLocalOnly;
}

export function requiresPasskeyPRFUnlock(params: {
  nodeMode: NodeSSHMode;
  localKeyOnly: boolean;
  useCustomLoginKey: boolean;
}): boolean {
  if (params.nodeMode === 'agent_tunnel') {
    return true;
  }
  if (params.localKeyOnly) {
    return false;
  }
  if (params.nodeMode === 'direct_tcp' && params.useCustomLoginKey) {
    return false;
  }
  return true;
}
