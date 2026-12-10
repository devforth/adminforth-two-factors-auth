import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { isoBase64URL, isoCBOR } from '@simplewebauthn/server/helpers';
import { PasskeyService } from '../dist/services/passkeyService.js';

const origin = 'http://localhost:3500';
const rpID = 'localhost';
const adminUser = { pk: 'user-1', dbUser: {} };

function createService() {
  let cookie;
  const created = [];
  const options = {
    passkeys: {
      credentialIdFieldName: 'id',
      credentialUserIdFieldName: 'user_id',
      credentialMetaFieldName: 'meta',
      settings: {
        expectedOrigin: origin,
        rp: { name: 'Test' },
        user: { nameField: 'email', displayNameField: 'email' },
        authenticatorSelection: { requireResidentKey: true, userVerification: 'required' },
      },
    },
  };
  const service = new PasskeyService(
    options,
    { config: { customization: { brandName: 'Test' } } },
    { getAuthUser: async () => ({ email: 'a@example.com' }), getSecret: () => 'SECRET' },
    { listByUserId: async () => [], getByCredentialId: async () => null, create: async (record) => created.push(record) },
    {
      setRegisterPasskeyTemporary: (_response, payload) => { cookie = payload; },
      getRegisterPasskeyTemporary: () => 'jwt',
      verifyRegisterPasskeyTemporary: async () => cookie,
    },
  );
  return { service, created };
}

// software authenticator: "none" attestation of a new EC key, as a browser would send it
function attestation(challenge, { alg, namedCurve, crv }) {
  const sha = (b) => crypto.createHash('sha256').update(b).digest();
  const b64u = (b) => isoBase64URL.fromBuffer(new Uint8Array(b));
  const jwk = crypto.generateKeyPairSync('ec', { namedCurve }).publicKey.export({ format: 'jwk' });
  const cose = isoCBOR.encode(new Map([[1, 2], [3, alg], [-1, crv], [-2, isoBase64URL.toBuffer(jwk.x)], [-3, isoBase64URL.toBuffer(jwk.y)]]));
  const credId = crypto.randomBytes(16);
  const credLen = Buffer.alloc(2);
  credLen.writeUInt16BE(credId.length);
  const authData = Buffer.concat([sha(rpID), Buffer.from([0x45]), Buffer.alloc(4), Buffer.alloc(16), credLen, credId, Buffer.from(cose)]);
  const clientData = Buffer.from(JSON.stringify({ type: 'webauthn.create', challenge, origin, crossOrigin: false }));
  const attestationObject = isoCBOR.encode(new Map([['fmt', 'none'], ['attStmt', new Map()], ['authData', new Uint8Array(authData)]]));
  return JSON.stringify({
    id: b64u(credId), rawId: b64u(credId), type: 'public-key', clientExtensionResults: {},
    response: { clientDataJSON: b64u(clientData), attestationObject: b64u(attestationObject), transports: ['internal'], publicKeyAlgorithm: alg },
  });
}

test('registration offers only Ed25519, ES256 and RS256, without runtime ML-DSA probing', async () => {
  const warnings = [];
  const onWarning = (warning) => warnings.push(warning.name);
  process.on('warning', onWarning);
  try {
    const result = await createService().service.createRegistrationOptions('both', adminUser, {});
    await new Promise((resolve) => setImmediate(resolve));
    assert.equal(result.ok, true);
    assert.deepEqual(result.data.pubKeyCredParams.map((p) => p.alg), [-8, -7, -257]);
    assert.deepEqual(warnings.filter((name) => name === 'ExperimentalWarning'), []);
  } finally {
    process.off('warning', onWarning);
  }
});

test('registration accepts an ES256 passkey and rejects algorithms outside the offered list', async () => {
  const { service, created } = createService();

  const options = (await service.createRegistrationOptions('both', adminUser, {})).data;
  const es256 = attestation(options.challenge, { alg: -7, namedCurve: 'P-256', crv: 1 });
  assert.deepEqual(await service.finishRegistration({ credential: es256, origin }, adminUser, []), { ok: true });
  assert.equal(created.length, 1);

  const next = (await service.createRegistrationOptions('both', adminUser, {})).data;
  const es384 = attestation(next.challenge, { alg: -35, namedCurve: 'P-384', crv: 2 });
  const result = await service.finishRegistration({ credential: es384, origin }, adminUser, []);
  assert.equal(result.ok, false);
  assert.match(result.error, /-35/);
  assert.equal(created.length, 1);
});
