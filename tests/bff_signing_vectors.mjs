import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { canonicalizeRequestTarget, deriveBffHmacKey, signBffRequest } from '../server/bffSigning.ts';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const vectorsPath = path.join(__dirname, 'vectors', 'bff_signing.json');

test('TypeScript HKDF-SHA256 HMAC BFF signing matches shared Python test vectors', () => {
  const doc = JSON.parse(fs.readFileSync(vectorsPath, 'utf8'));
  assert.ok(Array.isArray(doc.vectors) && doc.vectors.length >= 3);

  for (const vec of doc.vectors) {
    const derivedHex = deriveBffHmacKey(vec.service_token).toString('hex');
    assert.equal(derivedHex, vec.expected_derived_key_hex, `derived key mismatch for ${vec.name}`);

    const bodySha = crypto.createHash('sha256').update(vec.body, 'utf8').digest('hex');
    assert.equal(bodySha, vec.expected_body_sha256_hex, `body sha256 mismatch for ${vec.name}`);

    const canonTarget = canonicalizeRequestTarget(vec.path_with_query);
    assert.equal(canonTarget, vec.expected_canonical_target, `canonical target mismatch for ${vec.name}`);

    const signature = signBffRequest({
      serviceToken: vec.service_token,
      method: vec.method,
      pathWithQuery: vec.path_with_query,
      bodySha256Hex: bodySha,
      timestamp: vec.timestamp,
      nonce: vec.nonce,
      actingUser: vec.acting_user,
      actingRole: vec.acting_role,
      actingVer: vec.acting_ver,
      keyId: vec.key_id,
    });
    assert.equal(signature, vec.expected_signature, `signature mismatch for ${vec.name}`);
  }
});
