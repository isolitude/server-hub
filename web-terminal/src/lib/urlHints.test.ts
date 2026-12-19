import { describe, expect, it } from 'vitest';
import { parseUntrustedUrlHints } from './urlHints';

describe('parseUntrustedUrlHints', () => {
  it('accepts a valid node_id hint from query string', () => {
    expect(parseUntrustedUrlHints('?node_id=nas-home_01.prod')).toEqual({
      nodeId: 'nas-home_01.prod',
    });
  });

  it('ignores all dangerous or unauthorized query parameters including ticket and hub', () => {
    const result = parseUntrustedUrlHints(
      '?node_id=gpu-01&ticket=rly_abcdef123456&hub=https://evil.example&user=root&mode=direct_tcp&fingerprint=SHA256:fake&host_key=abc&cmd=rm%20-rf%20/&command=id&script=evil.js&ws_url=wss://evil.example/ws&target=127.0.0.1:22&key=secret&passphrase=pw',
    );
    expect(result).toEqual({ nodeId: 'gpu-01' });
    expect(Object.keys(result)).toEqual(['nodeId']);
  });

  it('discards invalid or injection-like node_id values', () => {
    expect(parseUntrustedUrlHints('?node_id=')).toEqual({});
    expect(parseUntrustedUrlHints('?node_id=..')).toEqual({});
    expect(parseUntrustedUrlHints('?node_id=node/../../etc')).toEqual({});
    expect(parseUntrustedUrlHints('?node_id=<script>alert(1)</script>')).toEqual({});
    expect(parseUntrustedUrlHints(`?node_id=${'a'.repeat(129)}`)).toEqual({});
    expect(parseUntrustedUrlHints('?node_id=bad%20space')).toEqual({});
  });

  it('parses safe display hints and short-lived relay ticket from fragment', () => {
    const result = parseUntrustedUrlHints(
      '?node_id=gpu-01',
      '#user=iso&mode=direct_tcp&host=203.0.113.10&port=2222&ticket=rly_AbCdEf123456&ticket_exp=1797685000&fingerprint=SHA256:evil&cmd=id&key=secret&passphrase=pw',
      'ssh.example.com',
    );
    expect(result).toEqual({
      nodeId: 'gpu-01',
      sshUsername: 'iso',
      sshMode: 'direct_tcp',
      sshHost: '203.0.113.10',
      sshPort: 2222,
      relayTicket: 'rly_AbCdEf123456',
      ticketExpiresAt: 1797685000,
    });
  });

  it('accepts loopback #hub ONLY when terminal itself runs on loopback', () => {
    expect(
      parseUntrustedUrlHints(
        '?node_id=dev-1',
        '#hub=http://127.0.0.1:18080/some/path',
        'localhost',
      ),
    ).toEqual({
      nodeId: 'dev-1',
      loopbackHubOrigin: 'http://127.0.0.1:18080',
    });

    // Reject remote hub even on loopback host.
    expect(
      parseUntrustedUrlHints('?node_id=dev-1', '#hub=https://evil.com', 'localhost'),
    ).toEqual({
      nodeId: 'dev-1',
    });

    // Reject ALL #hub values on production non-loopback domains.
    expect(
      parseUntrustedUrlHints(
        '?node_id=prod-1',
        '#hub=http://127.0.0.1:18080',
        'ssh.example.com',
      ),
    ).toEqual({
      nodeId: 'prod-1',
    });
    expect(
      parseUntrustedUrlHints(
        '?node_id=prod-1',
        '#hub=https://evil.com',
        'ssh.example.com',
      ),
    ).toEqual({
      nodeId: 'prod-1',
    });
  });

  it('parses Passkey auth flow and read-only identity token from fragment', () => {
    const result = parseUntrustedUrlHints(
      '?flow=login',
      '#login_id=0123456789abcdef0123456789abcdef&challenge=abcdefghijklmnopqrstuvwx&creds=CredIdOne_1234567890,CredIdTwo_1234567890&id_token=idt_AbCdEf1234567890',
      'ssh.example.com',
    );
    expect(result).toEqual({
      flow: 'login',
      loginId: '0123456789abcdef0123456789abcdef',
      challenge: 'abcdefghijklmnopqrstuvwx',
      allowCredentialIds: ['CredIdOne_1234567890', 'CredIdTwo_1234567890'],
      identityToken: 'idt_AbCdEf1234567890',
    });
    expect(parseUntrustedUrlHints('?flow=evil')).toEqual({});
  });
});
