import assert from 'node:assert/strict';
import test from 'node:test';
import { canRotate, connectionStrings, parseProxyList, parseProxyToken, withNewSession } from '../lib/proxies.mjs';

test('parses spreadsheet rows with type and provider columns', () => {
  const text = [
    '185\tsocks\tgw.proxy.example:1337:user1-country-us-sid-37067750-ttl-60:secret\tacme',
    'socks  gw.proxy.example:1337:user1-country-us-sid-5394237-ttl-60:secret  acme',
  ].join('\n');
  const { proxies, errors } = parseProxyList(text);
  assert.equal(errors.length, 0);
  assert.equal(proxies.length, 2);
  assert.deepEqual(
    { type: proxies[0].type, host: proxies[0].host, port: proxies[0].port, username: proxies[0].username, password: proxies[0].password },
    { type: 'socks5', host: 'gw.proxy.example', port: 1337, username: 'user1-country-us-sid-37067750-ttl-60', password: 'secret' },
  );
  assert.equal(proxies[0].label, 'sid 37067750');
  assert.equal(proxies[0].country, 'US');
  assert.equal(proxies[0].provider, 'acme');
});

test('parses URL and user:pass@host:port forms', () => {
  assert.equal(parseProxyToken('http://a:b@1.2.3.4:8080').type, 'http');
  const s = parseProxyToken('socks5://us%40er:p:w@host.example:1080');
  assert.equal(s.username, 'us@er');
  assert.equal(s.password, 'p:w');
  const plain = parseProxyToken('user:pass@host.example:9000');
  assert.equal(plain.port, 9000);
  assert.equal(parseProxyToken('user:pass:host.example:9000').host, 'host.example');
  assert.equal(parseProxyToken('host.example:9000').username, '');
});

test('skips duplicates, comments and reports bad lines', () => {
  const { proxies, errors } = parseProxyList('# c\nh.example:1:u:p\nh.example:1:u:p\nnot a proxy\n');
  assert.equal(proxies.length, 1);
  assert.equal(errors.length, 1);
  assert.equal(errors[0].line, 4);
});

test('the same proxy always gets the same id', () => {
  const a = parseProxyToken('h.example:1:u:p');
  const b = parseProxyToken('socks5://u:p@H.example:1');
  assert.equal(a.id, b.id);
});

test('a new session keeps everything but the session number', () => {
  const [original] = parseProxyList('unlimited.example.com:1337:user1-country-us-sid-37067750-ttl-60-udp:secret').proxies;
  assert.equal(canRotate(original), true);
  const fresh = withNewSession(original, '12345678');
  assert.equal(fresh.username, 'user1-country-us-sid-12345678-ttl-60-udp');
  assert.deepEqual([fresh.host, fresh.port, fresh.password, fresh.type, fresh.country, fresh.label], ['unlimited.example.com', 1337, 'secret', 'socks5', 'US', 'sid 12345678']);
  assert.notEqual(fresh.id, original.id);
  assert.notEqual(withNewSession(original).username, original.username);
  assert.equal(canRotate(parseProxyList('p.example.com:1080:plainuser:pw').proxies[0]), false);
  // Only a whole numeric sid token is a session; ordinary names are never rewritten.
  for (const username of ['corp-session-support', 'team-sid-abc', 'sidney-1234', 'x-sid-12ab-ttl-60']) {
    assert.equal(canRotate({ username }), false, username);
  }
  assert.equal(canRotate({ username: 'sid-42' }), true);
});

test('the provider label is the row’s own, then the one given, then the gateway domain', () => {
  const providers = (text, provider) => parseProxyList(text, { provider }).proxies.map((p) => p.provider);
  const text = 'gw.acme.com:1:u:p\tRow label\ngw.acme.com:2:u:p\n1.2.3.4:3:u:p';
  assert.deepEqual(providers(text, ' Acme  ISP '), ['Row label', 'Acme ISP', 'Acme ISP']);
  assert.deepEqual(providers(text), ['Row label', 'acme', '']);
  assert.deepEqual(providers('gw.acme.co.uk:1:u:p'), ['acme']);
});

test('connection strings import back as the same proxy', () => {
  for (const proxy of [
    { type: 'socks5', host: 'h.example', port: 1, username: 'us@er', password: 'p:w/#%,; é' },
    { type: 'socks5', host: 'h.example', port: 1, username: 'u:x', password: 'p' },
    { type: 'socks5', host: 'h.example', port: 1, username: 'u', password: 'p' },
    { type: 'http', host: 'h.example', port: 1, username: 'u', password: '' },
    { type: 'socks5', host: '1.2.3.4', port: 1, username: '', password: '' },
  ]) {
    const { url, plain } = connectionStrings(proxy);
    for (const text of plain ? [url, plain] : [url]) {
      const back = parseProxyList(text).proxies[0];
      for (const key of Object.keys(proxy)) assert.equal(back[key], proxy[key], `${text}: ${key}`);
    }
  }
  assert.equal(connectionStrings({ type: 'socks5', host: 'h.example', port: 1, username: 'u', password: 'p' }).plain, 'h.example:1:u:p');
});
