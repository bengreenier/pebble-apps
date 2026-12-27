import { openClientSecureChannel } from '@getpaseo/relay/e2ee';

export const DEFAULT_RELAY = { endpoint: 'relay.paseo.sh:443', useTls: true };

// How Pebble's PluginNetworkPolicy reads a host, so the plugin asks for the permission the app
// actually checks. Every URL is checked against exactly one permission: LocalNetwork for the hosts
// below, Internet/<host> for the rest. An Internet grant, even one with no domains, never covers a
// local host. So a relay on the LAN or a tailnet IP can only be reached with LocalNetwork, which
// the manifest declares as optional for that case. Plaintext ws:// is allowed only for these hosts.
// 'local', 'internet', or null for a host the app won't dial at all.
function reachOf(host) {
  if (host.includes(':')) return reachOfIpv6(host);
  if (host === 'localhost' || /\.(localhost|local|home\.arpa|internal)$/.test(host)) return 'local';
  // A DNS name's last label is never all digits, so anything else numeric must be a plain quad.
  if (!/(^|\.)\d+$/.test(host) && !/^0x/.test(host)) return 'internet';
  const quad = quadOf(host);
  return quad && reachOfIpv4(quad);
}

// Four 0-255 parts without leading zeros: a resolver reads 010 as octal.
function quadOf(host) {
  const parts = host.split('.');
  if (parts.length !== 4 || !parts.every(p => /^(0|[1-9]\d{0,2})$/.test(p) && Number(p) <= 255)) return null;
  return parts.map(Number);
}

function reachOfIpv4([a, b]) {
  return a === 10 || a === 127 || a === 0 || (a === 192 && b === 168) || (a === 172 && b >= 16 && b <= 31) ||
    (a === 169 && b === 254) || (a === 100 && b >= 64 && b <= 127) // the last is CGNAT, which Tailscale uses
    ? 'local' : 'internet';
}

function reachOfIpv6(host) {
  const at = host.lastIndexOf('::ffff:');
  const mapped = at === -1 ? '' : host.slice(at + 7);
  if (mapped) {
    if (mapped.includes('.')) {
      const quad = quadOf(mapped);
      return quad && reachOfIpv4(quad);
    }
    const words = mapped.split(':'); // ::ffff:c0a8:105
    if (words.length !== 2 || !words.every(w => /^[0-9a-f]{1,4}$/.test(w))) return null;
    const [high, low] = words.map(w => parseInt(w, 16));
    return reachOfIpv4([high >> 8, high & 255, low >> 8, low & 255]);
  }
  if (host === '::1' || host === '::') return 'local';
  const prefix = host.split(':')[0];
  // Unique-local (fc00::/7) and link-local (fe80::/10).
  return (prefix.length === 4 && /^f[cd]/.test(prefix)) || /^fe[89ab]/.test(prefix) ? 'local' : 'internet';
}

function isLocalHost(host) {
  return reachOf(host) === 'local';
}

/** Lowercase host of a canonical `host:port` endpoint, without IPv6 brackets. */
export function relayHost(relay) {
  return (relay || DEFAULT_RELAY).endpoint.replace(/:\d+$/, '').replace(/^\[|\]$/g, '');
}

export function isDefaultRelay(relay) {
  return !relay || (relay.endpoint === DEFAULT_RELAY.endpoint && relay.useTls === DEFAULT_RELAY.useTls);
}

// Any relay a daemon advertises. Its endpoint lands in a URL, so only a bare host and port pass.
// TLS is required unless the relay is on the local network. The relay never sees plaintext either
// way: the channel is end-to-end encrypted to the daemon key in the offer, in protected mode.
function parseRelay(relay) {
  if (!relay || typeof relay.endpoint !== 'string' || ![undefined, true, false].includes(relay.useTls)) return null;
  const match = /^(\[[0-9a-f:.]*:[0-9a-f:.]*\]|[a-z0-9.-]+)(?::(\d{1,5}))?$/i.exec(relay.endpoint);
  if (!match) return null;
  const host = match[1].toLowerCase();
  if (!host.startsWith('[') && (host.length > 253 ||
      !host.split('.').every(label => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label)))) return null;
  // Paseo reads a missing useTls from the port: 443 means TLS.
  const port = Number(match[2] ?? (relay.useTls === false ? 80 : 443));
  const useTls = relay.useTls ?? port === 443;
  if (port < 1 || port > 65535) return null;
  const parsed = { endpoint: host + ':' + port, useTls };
  const reach = reachOf(relayHost(parsed));
  if (!reach || (!useTls && reach !== 'local')) return null;
  return parsed;
}

export function parseOffer(input) {
  const fragment = input.toLowerCase().indexOf('#offer=');
  const code = fragment !== -1 ? input.slice(fragment + 7) : input.replace(/^offer=/i, '');
  if (!/^[\w+/-]+={0,2}$/.test(code) || code.length > 4096) throw Error('Invalid code');
  const offer = JSON.parse(atob(code.replace(/-/g, '+').replace(/_/g, '/')));
  const { serverId, daemonPublicKeyB64 } = offer;
  const relay = parseRelay(offer.relay);
  if (offer.v !== 2 || !/^srv_[\w-]+$/.test(serverId) ||
      !/^[A-Za-z0-9+/]{43}=$/.test(daemonPublicKeyB64) || !relay ||
      ![undefined, 'legacy', 'protected'].includes(offer.minimumSecurityMode)) {
    throw Error('Unsupported relay');
  }
  return { serverId, daemonPublicKeyB64, relay };
}

/** The client socket URL, matching Paseo's buildRelayWebSocketUrl. Default ports are left out. */
export function relayUrl(relay, serverId) {
  const { endpoint, useTls } = relay || DEFAULT_RELAY;
  const defaultPort = useTls ? ':443' : ':80';
  const authority = endpoint.endsWith(defaultPort) ? endpoint.slice(0, -defaultPort.length) : endpoint;
  return (useTls ? 'wss://' : 'ws://') + authority + '/ws?role=client&serverId=' + encodeURIComponent(serverId) + '&v=2';
}

// The manifest grants relay.paseo.sh at install. For any other relay the Pebble app refuses the
// first connection and adds "Connect to <domain>" to the plugin's permissions, so the plugin
// always connects first and only then asks Pebble.permissions, where the app has it, why it failed.
async function permissionState(relay) {
  const permissions = typeof Pebble !== 'undefined' && Pebble.permissions;
  if (!permissions || typeof permissions.query !== 'function') return null;
  const host = relayHost(relay);
  try { return await permissions.query(isLocalHost(host) ? 'LocalNetwork' : 'Internet/' + host); } catch { return null; }
}

// The relay sees the routing ID. Only the authenticated daemon gets the hello and task.
export function session(config, request) {
  return new Promise((resolve, reject) => {
    let socket, channel, sent = false, done = false;
    // Pebble owns the request deadline. Its plugin runtime has no JS timers.
    function finish(error, result, details) {
      if (done) return;
      done = true;
      socket?.close();
      if (error) reject({ code: error, sent: sent && request?.type === 'agent.create.request', messageSent: sent && request?.type === 'send_agent_message_request', ...details });
      else resolve(result);
    }
    let failing = false;
    function fail() {
      if (done || failing) return;
      if (isDefaultRelay(config.relay)) return finish('CONNECTION');
      // Stop the socket and ignore late frames now, so the outcome stays CONNECTION while the
      // permission check runs. Pebble owns the deadline if that check never answers.
      failing = true;
      socket?.close();
      const host = relayHost(config.relay);
      const details = permission => ({ relay: host, local: isLocalHost(host), permission });
      permissionState(config.relay).then(
        permission => finish('CONNECTION', null, details(permission)),
        () => finish('CONNECTION', null, details(null)),
      );
    }
    function receive(data) {
      if (done || failing || typeof data !== 'string') return;
      let frame;
      try { frame = JSON.parse(data); } catch { return; }
      const message = frame?.type === 'session' ? frame.message : frame;
      if (!message) return;
      const { type, payload } = message;
      if (type === 'hello.rejected') {
        finish(/password/.test(message.reason) ? 'AUTH' : 'REJECTED');
      } else if (!sent && type === 'status' && payload?.status === 'server_info') {
        if (payload.serverId !== config.serverId) return finish('IDENTITY');
        config.hostname = payload.hostname;
        if (!request) return finish(null, payload);
        sent = true;
        channel.send(JSON.stringify({ type: 'session', message: request })).catch(fail);
      } else if (sent && payload?.requestId === request.requestId &&
          ['rpc_error', 'send_agent_message_response', 'agent.create.response', 'fetch_workspaces_response', 'fetch_agents_response'].includes(type)) {
        finish(null, payload);
      }
    }

    // A host that refuses an ungranted domain may throw here rather than fire onerror.
    try {
      socket = new WebSocket(relayUrl(config.relay, config.serverId));
      socket.binaryType = 'arraybuffer';
    } catch {
      return fail();
    }
    socket.onerror = fail;
    socket.onclose = fail;
    socket.onopen = async () => {
      if (done) return;
      const transport = {
        send: data => socket.send(data),
        close: () => socket.close(),
      };
      socket.onmessage = ({ data }) => transport.onmessage?.({ data, isBinary: typeof data !== 'string' });
      socket.onclose = ({ code, reason }) => {
        transport.onclose?.(code, reason);
        fail();
      };
      try {
        channel = await openClientSecureChannel(transport, {
          daemonPublicKeyB64: config.daemonPublicKeyB64,
          minimumMode: 'protected',
          events: { onmessage: receive, onclose: fail, onerror: fail },
        });
        const hello = {
          type: 'hello', clientId: config.clientId, clientType: 'mobile', protocolVersion: 1,
          capabilities: { hello_rejection: true, evolvable_hello_rejection: true },
        };
        if (config.password) hello.auth = { kind: 'password', password: config.password };
        await channel.send(JSON.stringify(hello));
      } catch { fail(); }
    };
  });
}
