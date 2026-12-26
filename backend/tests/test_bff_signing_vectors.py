"""Verify Python HKDF-SHA256 HMAC BFF signing matches shared cross-language test vectors."""

import hashlib
import json
import pathlib
import sys
import unittest

BACKEND_ROOT = pathlib.Path(__file__).resolve().parents[1]
REPO_ROOT = BACKEND_ROOT.parent
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

import test_security_regressions  # noqa: F401,E402

from app.core.security import (  # noqa: E402
    canonicalize_request_target,
    derive_bff_hmac_key,
    sign_bff_request,
    verify_bff_request_signature,
)

VECTORS_FILE = REPO_ROOT / "tests" / "vectors" / "bff_signing.json"


class BffSigningVectorsTests(unittest.TestCase):
    def test_shared_hkdf_hmac_vectors(self) -> None:
        doc = json.loads(VECTORS_FILE.read_text(encoding="utf-8"))
        vectors = doc.get("vectors") or []
        self.assertGreaterEqual(len(vectors), 3)
        for vec in vectors:
            with self.subTest(vector=vec["name"]):
                derived_hex = derive_bff_hmac_key(vec["service_token"]).hex()
                self.assertEqual(derived_hex, vec["expected_derived_key_hex"])

                body_sha = hashlib.sha256(vec["body"].encode("utf-8")).hexdigest()
                self.assertEqual(body_sha, vec["expected_body_sha256_hex"])

                raw_path, _, raw_query = vec["path_with_query"].partition("?")
                self.assertEqual(
                    canonicalize_request_target(raw_path, raw_query),
                    vec["expected_canonical_target"],
                )

                sig = sign_bff_request(
                    service_token=vec["service_token"],
                    method=vec["method"],
                    path_with_query=vec["path_with_query"],
                    body_sha256_hex=body_sha,
                    timestamp=vec["timestamp"],
                    nonce=vec["nonce"],
                    acting_user=vec["acting_user"],
                    acting_role=vec["acting_role"],
                    key_id=vec["key_id"],
                    acting_ver=vec["acting_ver"],
                )
                self.assertEqual(sig, vec["expected_signature"])

                verified = verify_bff_request_signature(
                    service_token=vec["service_token"],
                    method=vec["method"],
                    path=raw_path,
                    query_string=raw_query,
                    body_sha256_hex=body_sha,
                    key_id=vec["key_id"],
                    timestamp_raw=str(vec["timestamp"]),
                    nonce=vec["nonce"],
                    acting_user=vec["acting_user"],
                    acting_role=vec["acting_role"],
                    acting_ver=str(vec["acting_ver"]),
                    signature=sig,
                    now_ts=vec["timestamp"],
                )
                self.assertEqual(
                    verified,
                    (vec["acting_user"], vec["acting_role"], vec["acting_ver"], vec["nonce"], vec["key_id"]),
                )


if __name__ == "__main__":
    unittest.main()
