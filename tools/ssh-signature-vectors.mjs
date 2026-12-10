// Generates testdata/ssh-signatures.json: SSH signatures of one fixed
// message, one case per key type and signature algorithm the agent may be
// handed, with for each the answer a verifier must give.
//
//   node tools/ssh-signature-vectors.mjs > testdata/ssh-signatures.json
//
// These pin what the agent's signature check accepts (a host key's
// session-bind signature, the signer's answer to a sign request) across
// upgrades of the crates underneath it. They are made by Node's OpenSSL,
// not by the Rust code they test.
//
// Only the Ed25519 key is fixed. The RSA and ECDSA keys are made fresh on
// every run and only their public halves are written out, so a new run
// gives other, equally valid, cases: implementations must verify
// `signature`, not reproduce it.

import { createPrivateKey, createPublicKey, generateKeyPairSync, sign } from 'node:crypto';

const b64u = (b) => Buffer.from(b).toString('base64url');
const u32 = (n) => { const b = Buffer.alloc(4); b.writeUInt32BE(n); return b; };
const string = (x) => Buffer.concat([u32(x.length), Buffer.from(x)]);
const mpint = (x) => {
  let b = Buffer.from(x);
  while (b.length > 1 && b[0] === 0 && !(b[1] & 0x80)) b = b.subarray(1);
  if (b[0] & 0x80) b = Buffer.concat([Buffer.from([0]), b]);
  return string(b);
};
const blob = (algorithm, body) => Buffer.concat([string(algorithm), string(body)]);

const data = Buffer.from('clavix-approve signature vector: verify, never reproduce', 'ascii');
const other = Buffer.from('clavix-approve signature vector: another message', 'ascii');

const cases = [];
// One valid case, and the same signature over another message.
function add(name, key, signature, valid = true) {
  cases.push({ name, key: b64u(key), data: data.toString('hex'), signature: b64u(signature), valid });
  if (valid) {
    cases.push({ name: `${name}, another message`, key: b64u(key), data: other.toString('hex'),
      signature: b64u(signature), valid: false });
  }
}

function ed25519() {
  const seed = Buffer.alloc(32, 0x77);
  const priv = createPrivateKey({
    key: Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), seed]), format: 'der', type: 'pkcs8',
  });
  const raw = createPublicKey(priv).export({ format: 'der', type: 'spki' }).subarray(-32);
  const key = Buffer.concat([string('ssh-ed25519'), string(raw)]);
  const sig = sign(null, data, priv);
  add('ssh-ed25519', key, blob('ssh-ed25519', sig));
  // The same bytes under a label that is not theirs.
  add('ssh-ed25519 signature labelled rsa-sha2-256', key, blob('rsa-sha2-256', sig), false);
}

function rsa(bits) {
  const { privateKey, publicKey } = generateKeyPairSync('rsa', { modulusLength: bits });
  const jwk = publicKey.export({ format: 'jwk' });
  const key = Buffer.concat([
    string('ssh-rsa'), mpint(Buffer.from(jwk.e, 'base64url')), mpint(Buffer.from(jwk.n, 'base64url')),
  ]);
  const sha256 = sign('sha256', data, privateKey);
  const sha512 = sign('sha512', data, privateKey);
  add(`rsa-sha2-256, ${bits} bits`, key, blob('rsa-sha2-256', sha256));
  add(`rsa-sha2-512, ${bits} bits`, key, blob('rsa-sha2-512', sha512));
  // A SHA-256 signature presented as SHA-512: the label decides the hash.
  add(`rsa-sha2-256 signature labelled rsa-sha2-512, ${bits} bits`, key, blob('rsa-sha2-512', sha256), false);
  // The retired SHA-1 scheme (RFC 8332 keeps the `ssh-rsa` key type, not
  // this signature algorithm): a correct signature, to be refused.
  add(`ssh-rsa (SHA-1), ${bits} bits`, key, blob('ssh-rsa', sign('sha1', data, privateKey)), false);
}

function ecdsa(curve, name, hash, size) {
  const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: curve });
  const jwk = publicKey.export({ format: 'jwk' });
  const coordinate = (v) => {
    const b = Buffer.from(v, 'base64url');
    return Buffer.concat([Buffer.alloc(size - b.length), b]);
  };
  const point = Buffer.concat([Buffer.from([4]), coordinate(jwk.x), coordinate(jwk.y)]);
  const algorithm = `ecdsa-sha2-${name}`;
  const key = Buffer.concat([string(algorithm), string(name), string(point)]);
  const rs = sign(hash, data, { key: privateKey, dsaEncoding: 'ieee-p1363' });
  const body = Buffer.concat([mpint(rs.subarray(0, size)), mpint(rs.subarray(size))]);
  add(algorithm, key, blob(algorithm, body));
}

ed25519();
rsa(2048);
rsa(4096);
ecdsa('P-256', 'nistp256', 'sha256', 32);
ecdsa('P-384', 'nistp384', 'sha384', 48);
ecdsa('P-521', 'nistp521', 'sha512', 66);

console.log(JSON.stringify({
  source: 'tools/ssh-signature-vectors.mjs',
  cases,
}, null, 2));
