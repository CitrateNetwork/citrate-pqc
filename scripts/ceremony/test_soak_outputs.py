#!/usr/bin/env python3
"""Unit tests for soak_outputs.py (the soak sitting's public outputs file, the 1Password import
templates and the op:// ref fill). THROWAWAY values only: every "key" here is random test bytes,
never a real ceremony key. Run: python3 scripts/ceremony/test_soak_outputs.py
"""
from __future__ import annotations

import base64
import copy
import hashlib
import json
import os
import secrets
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import soak_outputs as so  # noqa: E402

# The cutover template the outputs file must cover (a byte copy of
# ~/citrate-swarm/cutover/ceremony_outputs.template.json, 2026-12-09; see SOAK_TEMPLATE_PATHS).
TEMPLATE = {
    "op": {k: "op://citrate-soak/<26-char item id>/<field>" for k in (
        "treasury_signer_token", "commissary_catalog", "chatbot_relayer", "aa_identity_signer",
        "aa_sponsor_signer", "aa_registrar", "identity_mldsa_token", "treasury_signer",
        "bundler_mnemonic", "faucet", "fl_coordinator_operator", "frl_commit", "chain_read_token")},
    "holders": {"grant_owner": None, "fl_coordinator": None, "fl_frl_committer": None, "initial_attestor": None},
    "holders_factory_data": {"initial_attestor": None},
    "identity": {"mldsa_pub": None, "mldsa_kid": None},
    "models": {"gemma4_e4b": None},
    "node": {k: None for k in ("validator_activation_height", "block_v2", "genesis_profile",
                               "bootnodes", "chain_rev", "gen_name", "consensus_fingerprint")},
    "release": {"updater_mldsa_pub": None, "capsule_mldsa_pub": None, "catalog_mldsa_pub": None},
    "validators": {f"citrate-prod-{i}": {"coinbase": None} for i in range(1, 8)},
}


def paths(d, pre=""):
    out = set()
    if isinstance(d, dict):
        for k, v in d.items():
            p = f"{pre}.{k}" if pre else k
            out.add(p)
            out |= paths(v, p)
    return out


def skeleton(d):
    """Key order and value types, no values: the file LAYOUT."""
    if isinstance(d, dict):
        return [(k, skeleton(v)) for k, v in d.items()]
    if isinstance(d, list):
        return ["list", [skeleton(x) for x in d]]
    return type(d).__name__


HOT = ("role:InitialAttestor", "role:FLCoordinator", "role:FLCommitter")


def fake_pair():
    return {"ml_dsa_65": secrets.token_hex(1952), "keccak256": secrets.token_hex(32)}


def fake_classical():
    return {"secp256k1": "04" + secrets.token_hex(64), "keccak256": secrets.token_hex(32),
            "address": "0x" + secrets.token_hex(20)}


def fake_public(labels=None):
    labels = labels or so.SOAK_HOLDER_LABELS
    k3 = {}
    for lab in labels:
        n, t = (1, 1) if lab in HOT else (5, 3)
        k3[lab] = {
            "mode": "hybrid", "threshold": t, "guardian_threshold": 2, "recovery_delay_s": 1209600,
            "signers": [{"index": i, "pq": fake_pair(), "classical": fake_classical()} for i in range(1, n + 1)],
            "guardians": [{"index": j, "pq": fake_pair(), "classical": fake_classical()} for j in range(1, 4)],
        }
    return {
        "core_pq_release_keys": {
            "format": "citrate-core pq release keys v1", "note": "test",
            "updater": {"ed25519": secrets.token_hex(32), "ml_dsa_65": secrets.token_hex(1952)},
            "catalog": {"ed25519": secrets.token_hex(32), "ml_dsa_65": secrets.token_hex(1952)},
        },
        "agent_runtime_capsule_ml_dsa_65": secrets.token_hex(1952),
        "identity_kyc_pq_recovery_pubkey_b64": base64.b64encode(secrets.token_bytes(1216)).decode(),
        "identity_token_ml_dsa_65": secrets.token_hex(1952),
        "paymaster_sponsor_ml_dsa_65": fake_pair(),
        "identity_kyc_dedup_key_id": secrets.token_hex(16),
        "k3_genesis_accounts": k3,
        "producer_storage_key_ids": {h: secrets.token_hex(16) for h in so.SOAK_STORAGE_HOSTS},
    }


class PublicOutputs(unittest.TestCase):
    def setUp(self):
        self.pub = fake_public()
        self.out = so.build_outputs(self.pub, kind="soak", public_sha256="ab" * 32)

    def test_every_template_path_is_present(self):
        missing = paths(TEMPLATE) - paths(self.out)
        self.assertEqual(missing, set(), f"template paths missing from the outputs: {sorted(missing)}")

    def test_template_matches_the_cutover_copy_when_present(self):
        p = Path(os.path.expanduser("~/citrate-swarm/cutover/ceremony_outputs.template.json"))
        if not p.exists():
            self.skipTest("cutover template not on this machine (CI): the embedded copy is checked")
        live = json.loads(p.read_text())
        live.pop("_comment", None)
        self.assertEqual(paths(live) - paths(self.out), set())

    def test_every_role_is_present(self):
        h = self.out["allocation"]["TOK1B_HOLDERS_JSON"]["holders"]
        self.assertEqual([x["label"] for x in h], list(so.SOAK_HOLDER_LABELS))
        self.assertEqual(len(so.SOAK_HOLDER_LABELS), 18)
        for need in ("RESERVE_A", "RESERVE_B", "RESERVE_C", "beneficiary:TeamVesting", "role:Guardian",
                     "role:Emergency", "role:Orchestrator", "role:InitialAttestor", "role:PaymasterOwner",
                     "role:FLCoordinator", "role:FLCommitter"):
            self.assertIn(need, so.SOAK_HOLDER_LABELS)
        for i in range(7):
            self.assertIn(f"producer:{i}", so.SOAK_HOLDER_LABELS)
        for i in range(1, 8):
            self.assertEqual(self.out["validators"][f"citrate-prod-{i}"]["coinbase_label"], f"producer:{i - 1}")
        r = self.out["release"]
        self.assertEqual(r["updater_mldsa_pub"], self.pub["core_pq_release_keys"]["updater"]["ml_dsa_65"])
        self.assertEqual(r["catalog_mldsa_pub"], self.pub["core_pq_release_keys"]["catalog"]["ml_dsa_65"])
        self.assertEqual(r["capsule_mldsa_pub"], self.pub["agent_runtime_capsule_ml_dsa_65"])
        self.assertEqual(r["core_pq_release_keys"], self.pub["core_pq_release_keys"])
        i = self.out["identity"]
        pk = bytes.fromhex(self.pub["identity_token_ml_dsa_65"])
        self.assertEqual(base64.urlsafe_b64decode(i["mldsa_pub"] + "=" * (-len(i["mldsa_pub"]) % 4)), pk)
        self.assertEqual(i["pq_pin"], f"{i['mldsa_kid']}:{i['mldsa_pub']}")
        self.assertNotIn("=", i["mldsa_pub"])
        self.assertEqual(i["kyc_pq_recovery_pubkey_b64"], self.pub["identity_kyc_pq_recovery_pubkey_b64"])
        a = self.out["allocation"]
        self.assertEqual(a["TOK1B_PAYMASTER_SPONSOR_PK_HASH"], "0x" + self.pub["paymaster_sponsor_ml_dsa_65"]["keccak256"])
        self.assertEqual(sorted(self.out["producer_storage_key_ids"]), sorted(so.SOAK_STORAGE_HOSTS))
        # The op refs this sitting creates are named (filled by fill-op-refs after the import).
        self.assertEqual(set(self.out["_op_items"]), {"identity_mldsa_token", "aa_sponsor_signer",
                                                      "fl_coordinator_operator", "fl_coordinator_operator_cosigner",
                                                      "frl_commit", "frl_commit_cosigner", "fl_bundler_api_key"})

    def test_fl_hot_signers_are_marked_and_wired(self):
        # Lead G-16 (owner R8.4): FL coordinator + FRL committer are hot, limited-authority
        # signers: ONE hybrid signer pair (threshold 1) each, loaded on the FL host by op:// only.
        self.assertEqual(so.signer_policy("role:FLCoordinator"), (1, 1))
        self.assertEqual(so.signer_policy("role:FLCommitter"), (1, 1))
        self.assertEqual(so.signer_policy("role:Guardian"), (5, 3))
        fl = self.out["fl"]
        for key, lab, op_pq, op_ec in (("coordinator", "role:FLCoordinator", "fl_coordinator_operator", "fl_coordinator_operator_cosigner"),
                                       ("committer", "role:FLCommitter", "frl_commit", "frl_commit_cosigner")):
            src = self.pub["k3_genesis_accounts"][lab]["signers"][0]
            self.assertEqual(fl[key]["account_label"], lab)
            self.assertEqual(fl[key]["signer_index"], 0)
            self.assertEqual(fl[key]["ml_dsa_65_keccak256"], "0x" + src["pq"]["keccak256"])
            self.assertEqual(fl[key]["cosigner"], src["classical"]["address"])
            self.assertTrue(fl[key]["custody"].startswith("hot, limited authority"))
            self.assertIs(fl[key]["funded_at_genesis"], False)
            it = self.out["_op_items"]
            self.assertEqual(it[op_pq]["vault"], "citrate-soak-fl")
            self.assertEqual(it[op_pq]["title"], f"soak-fl-{key}-signer")
            self.assertEqual(it[op_pq]["field"], "ml_dsa_65_seed")
            self.assertEqual(it[op_ec]["field"], "secp256k1_seed")
            self.assertIn(op_pq, self.out["op"])
            self.assertIn(op_ec, self.out["op"])
        self.assertIn("fl_coordinator", self.out["holders"])
        self.assertIn("fl_frl_committer", self.out["holders"])
        # The vault item says so too (the owner sees "hot" when importing).
        notes = {t: n for t, n, _ in so._items("soak")}
        self.assertIn("hot, limited authority", notes["soak-fl-coordinator-signer"])
        self.assertIn("hot, limited authority", notes["soak-fl-committer-signer"])

    def test_fl_signers_live_only_in_the_dedicated_fl_vault(self):
        # REVIEWER-C2 / lead: the FL host's service account reads ONE vault holding only the two
        # FL signer pairs; a compromised FL host must not reach any other soak secret (the FL
        # accounts' guardians included: they are the recovery path).
        for kind, main_v, fl_v in (("soak", "citrate-soak", "citrate-soak-fl"),
                                   ("practice", "citrate-soak-practice", "citrate-soak-fl-practice")):
            self.assertEqual(so.vault_name(kind), main_v)
            self.assertEqual(so.fl_vault_name(kind), fl_v)
            items = so._items(kind)
            fl_items = [(t, fs) for t, _, fs in items if so.item_vault(t, kind) == fl_v]
            self.assertEqual(sorted(t for t, _ in fl_items),
                             sorted(so._title(kind, f"fl-{k}-signer") for k in ("coordinator", "committer")))
            fl_seeds = {f"k3-role-fl{r}-signer-1-{a}" for r in ("coordinator", "committer") for a in ("ml-dsa-65", "secp256k1")}
            self.assertEqual({src[1] for _, fs in fl_items for _, src in fs}, fl_seeds)
            for t, _, fs in items:
                if so.item_vault(t, kind) == fl_v:
                    continue
                self.assertEqual(so.item_vault(t, kind), main_v, t)
                self.assertFalse({src[1] for _, src in fs if src[0] == "seed"} & fl_seeds, f"an FL signer seed is in {t}")
            k3 = {t: [f for f, _ in fs] for t, _, fs in items}
            for r in ("flcoordinator", "flcommitter"):
                g = k3[so._title(kind, f"k3-role-{r}")]
                self.assertTrue(g and all(f.startswith("guardian_") for f in g), g)
        out = self.out
        self.assertEqual(out["vaults"], {"main": "citrate-soak", "fl": "citrate-soak-fl"})
        self.assertEqual({v["vault"] for v in out["vault_items"]}, {"citrate-soak", "citrate-soak-fl"})
        self.assertEqual(sorted(v["title"] for v in out["vault_items"] if v["vault"] == "citrate-soak-fl"),
                         ["soak-fl-bundler-api-key", "soak-fl-committer-signer", "soak-fl-coordinator-signer"])

    def test_bundler_api_key_is_copied_into_the_fl_vault_by_reference(self):
        # Lead: the FL sender also needs BUNDLER_API_KEY and its service account reads only the FL
        # vault. The kit never holds that key: the import copies it from an existing 1Password
        # item (op read | op item create), so it is a known, COPIED item of the FL vault.
        out = self.out
        (it,) = [v for v in out["vault_items"] if v["title"] == "soak-fl-bundler-api-key"]
        self.assertEqual((it["vault"], it["fields"], it["copied"]), ("citrate-soak-fl", ["credential"], True))
        self.assertEqual(out["_op_items"]["fl_bundler_api_key"],
                         {"vault": "citrate-soak-fl", "title": "soak-fl-bundler-api-key", "field": "credential"})
        self.assertIn("fl_bundler_api_key", out["op"])
        self.assertNotIn("soak-fl-bundler-api-key", so.vault_item_titles("soak"))  # no kit template
        self.assertIn("soak-fl-bundler-api-key", so.all_vault_item_titles("soak"))
        self.assertEqual(so.item_vault("practice-soak-fl-bundler-api-key", "practice"), "citrate-soak-fl-practice")

    def test_holder_configs_are_pqaccount_valid(self):
        for h in self.out["allocation"]["TOK1B_HOLDERS_JSON"]["holders"]:
            lab = h["label"]
            src = self.pub["k3_genesis_accounts"][lab]
            # role:InitialAttestor: ONE hybrid signer pair (the identity service's SBT attestor key),
            # threshold 1 (lead decision 2026-12-09T12:39:58Z (2)); every other holder 3-of-5.
            n, t = (1, 1) if lab in HOT else (5, 3)
            self.assertEqual((h["threshold"], h["mode"], h["guardianThreshold"], h["recoveryDelay"]), (t, 1, 2, 1209600))
            self.assertEqual(len(h["signers"]), n)
            self.assertEqual(len(h["guardians"]), 3)
            # Sorted strictly ascending (PQAccount InvalidConfig 2 / 7), co-signers aligned per pair.
            self.assertEqual(h["signers"], sorted(set(h["signers"])))
            self.assertEqual(h["guardians"], sorted(set(h["guardians"])))
            pairs = {"0x" + s["pq"]["keccak256"]: s["classical"]["address"] for s in src["signers"]}
            self.assertEqual([pairs[s] for s in h["signers"]], h["signerCosigners"])
            gpairs = {"0x" + g["pq"]["keccak256"]: g["classical"]["address"] for g in src["guardians"]}
            self.assertEqual([gpairs[g] for g in h["guardians"]], h["guardianCosigners"])
            self.assertEqual(h["userSalt"], so.user_salt(lab, "soak"))
            self.assertRegex(h["userSalt"], r"^0x[0-9a-f]{64}$")

    def test_attestor_policy_is_fixed_per_label(self):
        a = self.out["identity"]["sbt_attestor"]
        src = self.pub["k3_genesis_accounts"]["role:InitialAttestor"]["signers"][0]
        self.assertEqual(a, {"account_label": "role:InitialAttestor", "signer_index": 0,
                             "ml_dsa_65_keccak256": "0x" + src["pq"]["keccak256"],
                             "cosigner": src["classical"]["address"]})
        self.assertEqual(self.out["identity"]["kyc_dedup_key_id"], self.pub["identity_kyc_dedup_key_id"])
        # The attestor cannot be cut as 3-of-5, and no other holder as threshold 1.
        bad = copy.deepcopy(self.pub)
        bad["k3_genesis_accounts"]["role:InitialAttestor"] = copy.deepcopy(bad["k3_genesis_accounts"]["RESERVE_A"])
        with self.assertRaises(so.Refused):
            so.build_outputs(bad, kind="soak", public_sha256="ab" * 32)
        bad = copy.deepcopy(self.pub)
        bad["k3_genesis_accounts"]["role:Guardian"] = copy.deepcopy(self.pub["k3_genesis_accounts"]["role:InitialAttestor"])
        with self.assertRaises(so.Refused):
            so.build_outputs(bad, kind="soak", public_sha256="ab" * 32)
        bad = copy.deepcopy(self.pub)
        bad["identity_kyc_dedup_key_id"] = "zz"
        with self.assertRaises(so.Refused):
            so.build_outputs(bad, kind="soak", public_sha256="ab" * 32)

    def test_refuses_a_reused_key(self):
        bad = copy.deepcopy(self.pub)
        a, b = bad["k3_genesis_accounts"]["RESERVE_A"], bad["k3_genesis_accounts"]["RESERVE_B"]
        b["guardians"][0]["classical"] = copy.deepcopy(a["signers"][0]["classical"])
        with self.assertRaises(so.Refused):
            so.build_outputs(bad, kind="soak", public_sha256="ab" * 32)
        bad = copy.deepcopy(self.pub)
        r = bad["k3_genesis_accounts"]["role:Guardian"]
        r["guardians"][1]["pq"] = copy.deepcopy(r["signers"][2]["pq"])
        with self.assertRaises(so.Refused):
            so.build_outputs(bad, kind="soak", public_sha256="ab" * 32)

    def test_refuses_a_missing_role(self):
        bad = copy.deepcopy(self.pub)
        del bad["k3_genesis_accounts"]["producer:6"]
        with self.assertRaises(so.Refused):
            so.build_outputs(bad, kind="soak", public_sha256="ab" * 32)
        bad = copy.deepcopy(self.pub)
        bad["identity_token_ml_dsa_65"] = ""
        with self.assertRaises(so.Refused):
            so.build_outputs(bad, kind="soak", public_sha256="ab" * 32)

    def test_deterministic_layout(self):
        other = so.build_outputs(fake_public(), kind="soak", public_sha256="cd" * 32)
        self.assertEqual(skeleton(so.canonical(self.out)), skeleton(so.canonical(other)))
        self.assertEqual(so.dumps(self.out), so.dumps(json.loads(so.dumps(self.out))))
        self.assertTrue(so.dumps(self.out).endswith("\n"))

    def test_practice_is_marked_and_salted_apart(self):
        p = so.build_outputs(self.pub, kind="practice", public_sha256="ab" * 32)
        self.assertEqual(p["ceremony_kind"], "practice")
        self.assertEqual(self.out["ceremony_kind"], "soak")
        self.assertNotEqual(p["allocation"]["TOK1B_HOLDERS_JSON"]["holders"][0]["userSalt"],
                            self.out["allocation"]["TOK1B_HOLDERS_JSON"]["holders"][0]["userSalt"])
        self.assertTrue(p["identity"]["mldsa_kid"].startswith("citrate-practice-"))
        self.assertEqual(p["_op_items"]["identity_mldsa_token"]["vault"], "citrate-soak-practice")

    def test_no_value_looks_secret(self):
        text = so.dumps(self.out)
        for word in ('"priv"', '"seed"', "PRIVATE", '"storage_key"'):
            self.assertNotIn(word, text)


class SecretsAndImport(unittest.TestCase):
    """The op-import templates and the identity jwks-pq.json, from a throwaway ceremony dir."""

    def setUp(self):
        self.t = tempfile.TemporaryDirectory()
        self.dir = Path(self.t.name) / "ceremony"
        (self.dir / "seeds").mkdir(parents=True)
        (self.dir / "storage").mkdir()
        self.pub = fake_public()
        names = ["updater-ed25519", "updater-ml-dsa-65", "catalog-ed25519", "catalog-ml-dsa-65",
                 "capsule-ml-dsa-65", "kyc-recovery-x-wing", "identity-token-ml-dsa-65",
                 "paymaster-sponsor-ml-dsa-65", "kyc-dedup-hmac"]
        for lab in so.SOAK_HOLDER_LABELS:
            s = so.slug(lab)
            for i in range(1, (2 if lab in HOT else 6)):
                names += [f"k3-{s}-signer-{i}-ml-dsa-65", f"k3-{s}-signer-{i}-secp256k1"]
            for j in range(1, 4):
                names += [f"k3-{s}-guardian-{j}-ml-dsa-65", f"k3-{s}-guardian-{j}-secp256k1"]
        self.seeds = {}
        for n in names:
            b = secrets.token_bytes(32)
            self.seeds[n] = b
            (self.dir / "seeds" / f"{n}.seed").write_bytes(b)
        self.storage = {}
        for h in so.SOAK_STORAGE_HOSTS:
            k = secrets.token_hex(32)
            self.storage[h] = k
            (self.dir / "storage" / f"{h}.key").write_text(k + "\n")
        self.pub["identity_kyc_dedup_key_id"] = so.dedup_key_id(self.seeds["kyc-dedup-hmac"])
        (self.dir / "public.json").write_text(json.dumps(self.pub))
        so.write_secrets(self.dir, kind="soak")

    def tearDown(self):
        self.t.cleanup()

    def test_jwks_is_identitys_format_and_owner_only(self):
        p = self.dir / "identity" / "jwks-pq.json"
        self.assertEqual(stat.S_IMODE(p.stat().st_mode), 0o600)
        j = json.loads(p.read_text())
        (k,) = j["keys"]
        self.assertEqual((k["kty"], k["alg"], k["use"]), ("AKP", "ML-DSA-65", "sig"))
        pad = lambda s: s + "=" * (-len(s) % 4)  # noqa: E731
        self.assertEqual(base64.urlsafe_b64decode(pad(k["priv"])), self.seeds["identity-token-ml-dsa-65"])
        self.assertEqual(base64.urlsafe_b64decode(pad(k["pub"])), bytes.fromhex(self.pub["identity_token_ml_dsa_65"]))
        out = so.build_outputs(self.pub, kind="soak", public_sha256="ab" * 32)
        self.assertEqual(k["kid"], out["identity"]["mldsa_kid"])
        self.assertEqual(k["pub"], out["identity"]["mldsa_pub"])

    def test_every_secret_lands_in_exactly_one_vault_item(self):
        d = self.dir / "op-import"
        items = sorted(d.glob("*.json"))
        titles = [json.loads(p.read_text())["title"] for p in items]
        self.assertEqual(titles, sorted(so.vault_item_titles("soak")))
        self.assertEqual(len(titles), 6 + 18 + 1 + 1 + 2)
        values = []
        for p in items:
            self.assertEqual(stat.S_IMODE(p.stat().st_mode), 0o600)
            it = json.loads(p.read_text())
            self.assertEqual(it["category"], "SECURE_NOTE")
            for f in it["fields"]:
                if f.get("purpose") == "NOTES":
                    continue
                self.assertEqual(f["type"], "CONCEALED", f["label"])
                self.assertRegex(f["label"], r"^[a-z0-9_]+$")
                values.append(f["value"])
        # The identity token seed travels only inside jwks_pq_json (its `priv`), never alone.
        want = [b.hex() for n, b in self.seeds.items() if n != "identity-token-ml-dsa-65"]
        want += list(self.storage.values())
        missing = [i for i, w in enumerate(want) if w not in values]
        self.assertEqual(missing, [], "secrets with no vault field (indices only)")
        self.assertNotIn(self.seeds["identity-token-ml-dsa-65"].hex(), values)
        self.assertEqual(len(values), len(want) + 1)
        jw = (self.dir / "identity" / "jwks-pq.json").read_text()
        self.assertIn(json.dumps(json.loads(jw), separators=(",", ":")), values)
        # verify.tsv holds sha256 of each value, never a value.
        tsv = (d.parent / "op-import.verify.tsv").read_text()
        for v in values:
            self.assertTrue(v not in tsv, "a value is in verify.tsv")
            self.assertTrue(hashlib.sha256(v.encode()).hexdigest() in tsv, "a value hash is missing")
        self.assertEqual(len(tsv.strip().splitlines()), len(values))

    def test_identity_host_files_are_0400_and_exactly_the_keys(self):
        # Lead decision 2026-12-09T12:39:58Z: the identity host gets the KYC dedup HMAC key and the
        # SBT attestor signer pair as 0400 files (identity#88 KYC_DEDUP_KEY_REF, identity#87
        # SBT_ATTESTOR_MLDSA_SEED_FILE / SBT_ATTESTOR_SECP_KEY_FILE).
        d = self.dir / "identity"
        want = {"kyc-dedup.key": "kyc-dedup-hmac",
                "sbt-attestor-mldsa.seed": "k3-role-initialattestor-signer-1-ml-dsa-65",
                "sbt-attestor-secp.key": "k3-role-initialattestor-signer-1-secp256k1"}
        for f, seed in want.items():
            p = d / f
            self.assertEqual(stat.S_IMODE(p.stat().st_mode), 0o400, f)
            self.assertEqual(p.read_bytes(), self.seeds[seed], f)
        it = json.loads((self.dir / "op-import" / "soak-kyc-dedup-key.json").read_text())
        vals = {f["label"]: f["value"] for f in it["fields"] if f.get("purpose") != "NOTES"}
        self.assertEqual(vals, {"hmac_key": self.seeds["kyc-dedup-hmac"].hex()})

    def test_refuses_a_dedup_key_that_is_not_the_public_id(self):
        d2 = Path(self.t.name) / "again2"
        os.rename(self.dir, d2)
        for sub in ("identity", "op-import"):
            for p in (d2 / sub).glob("*"):
                os.chmod(p, 0o600)
                p.unlink()
            (d2 / sub).rmdir()
        (d2 / "op-import.verify.tsv").unlink()
        pub = json.loads((d2 / "public.json").read_text())
        pub["identity_kyc_dedup_key_id"] = so.dedup_key_id(secrets.token_bytes(32))
        (d2 / "public.json").write_text(json.dumps(pub))
        with self.assertRaises(so.Refused):
            so.write_secrets(d2, kind="soak")

    def test_notes_carry_no_secret(self):
        for p in (self.dir / "op-import").glob("*.json"):
            it = json.loads(p.read_text())
            notes = [f["value"] for f in it["fields"] if f.get("purpose") == "NOTES"]
            for n in notes:
                for b in self.seeds.values():
                    self.assertNotIn(b.hex(), n)
                for k in self.storage.values():
                    self.assertNotIn(k, n)

    def test_refuses_a_missing_seed(self):
        (self.dir / "seeds" / "k3-producer-3-guardian-2-secp256k1.seed").unlink()
        d2 = Path(self.t.name) / "again"
        os.rename(self.dir, d2)
        for sub in ("identity", "op-import"):
            for p in (d2 / sub).glob("*"):
                os.chmod(p, 0o600)
                p.unlink()
            (d2 / sub).rmdir()
        (d2 / "op-import.verify.tsv").unlink()
        with self.assertRaises(so.Refused):
            so.write_secrets(d2, kind="soak")


class Routing(unittest.TestCase):
    """REVIEWER-C2 @521d4aa9: the import routes items by the CODE's item_vault(), checked before
    any item is created; the outputs file (public USB, not under op-import.sha256) can never
    move a secret into the FL vault."""

    def setUp(self):
        self.out = so.build_outputs(fake_public(), kind="soak", public_sha256="ab" * 32)
        self.titles = so.vault_item_titles("soak")

    def test_a_correct_file_passes_and_fl_gets_exactly_the_widened_set(self):
        r = so.check_routing(self.out, self.titles)
        self.assertEqual(sorted(r["citrate-soak-fl"]),
                         ["soak-fl-bundler-api-key", "soak-fl-committer-signer", "soak-fl-coordinator-signer"])
        self.assertEqual(len(r["citrate-soak"]), len(self.titles) - 2)

    def test_misrouted_outputs_are_refused(self):
        for title, to in (("soak-k3-reserve-a", "citrate-soak-fl"), ("soak-storage-keys", "citrate-soak-fl"),
                          ("soak-fl-coordinator-signer", "citrate-soak"), ("soak-fl-bundler-api-key", "citrate-soak")):
            bad = copy.deepcopy(self.out)
            next(i for i in bad["vault_items"] if i["title"] == title)["vault"] = to
            with self.assertRaises(so.Refused, msg=title):
                so.check_routing(bad, self.titles)
        bad = copy.deepcopy(self.out)
        bad["_op_items"]["frl_commit"]["vault"] = "citrate-soak"
        with self.assertRaises(so.Refused):
            so.check_routing(bad, self.titles)
        bad = copy.deepcopy(self.out)
        bad["vaults"]["fl"] = "citrate-soak"
        with self.assertRaises(so.Refused):
            so.check_routing(bad, self.titles)

    def test_items_must_be_exactly_the_codes(self):
        bad = copy.deepcopy(self.out)
        bad["vault_items"] = [i for i in bad["vault_items"] if i["title"] != "soak-fl-bundler-api-key"]
        with self.assertRaises(so.Refused):
            so.check_routing(bad, self.titles)
        bad = copy.deepcopy(self.out)
        next(i for i in bad["vault_items"] if i["title"] == "soak-k3-reserve-b")["copied"] = True
        with self.assertRaises(so.Refused):
            so.check_routing(bad, self.titles)
        with self.assertRaises(so.Refused):  # a template the code does not know
            so.check_routing(self.out, self.titles + ["soak-extra"])
        with self.assertRaises(so.Refused):  # a missing template
            so.check_routing(self.out, self.titles[1:])


class FillOpRefs(unittest.TestCase):
    def test_fills_refs_by_item_id_and_refuses_ambiguity(self):
        out = so.build_outputs(fake_public(), kind="soak", public_sha256="ab" * 32)
        listing = [{"id": "a" * 26, "title": "soak-identity-mldsa-token", "vault": {"name": "citrate-soak"}},
                   {"id": "b" * 26, "title": "soak-paymaster-sponsor-ml-dsa-65", "vault": {"name": "citrate-soak"}}]
        listing += [{"id": secrets.token_hex(13), "title": t, "vault": {"name": so.item_vault(t, "soak")}}
                    for t in so.all_vault_item_titles("soak") if t not in {x["title"] for x in listing}]
        filled = so.fill_op_refs(out, listing)
        fl_id = next(x["id"] for x in listing if x["title"] == "soak-fl-committer-signer")
        self.assertEqual(filled["op"]["frl_commit"], f"op://citrate-soak-fl/{fl_id}/ml_dsa_65_seed")
        self.assertEqual(filled["op"]["frl_commit_cosigner"], f"op://citrate-soak-fl/{fl_id}/secp256k1_seed")
        bk = next(x["id"] for x in listing if x["title"] == "soak-fl-bundler-api-key")
        self.assertEqual(filled["op"]["fl_bundler_api_key"], f"op://citrate-soak-fl/{bk}/credential")
        with self.assertRaises(so.Refused):  # the copied key is required in the FL vault
            so.fill_op_refs(out, [x for x in listing if x["title"] != "soak-fl-bundler-api-key"])
        with self.assertRaises(so.Refused):  # an FL signer item imported into the main vault
            so.fill_op_refs(out, [dict(x, vault={"name": "citrate-soak"}) for x in listing])
        with self.assertRaises(so.Refused):  # a main-vault item imported into the FL vault
            so.fill_op_refs(out, [dict(x, vault={"name": "citrate-soak-fl"}) if x["title"] == "soak-storage-keys" else x
                                  for x in listing])
        self.assertEqual(filled["op"]["identity_mldsa_token"], "op://citrate-soak/" + "a" * 26 + "/jwks_pq_json")
        self.assertEqual(filled["op"]["aa_sponsor_signer"], "op://citrate-soak/" + "b" * 26 + "/ml_dsa_65_seed")
        self.assertIsNone(filled["op"]["faucet"])
        with self.assertRaises(so.Refused):  # an item missing from the vault
            so.fill_op_refs(out, listing[1:])
        with self.assertRaises(so.Refused):  # two items with one title
            so.fill_op_refs(out, listing + [dict(listing[0], id="c" * 26)])
        with self.assertRaises(so.Refused):  # practice outputs never take a citrate-soak listing
            so.fill_op_refs(so.build_outputs(fake_public(), kind="practice", public_sha256="ab" * 32), listing)
        with self.assertRaises(so.Refused):  # a listing that carries field values is refused
            so.fill_op_refs(out, [dict(x, fields=[{"value": "x"}]) for x in listing])

    def test_cli_never_prints_a_listing_value(self):
        with tempfile.TemporaryDirectory() as t:
            o = Path(t) / "out.json"
            o.write_text(so.dumps(so.build_outputs(fake_public(), kind="soak", public_sha256="ab" * 32)))
            lst = Path(t) / "list.json"
            lst.write_text(json.dumps([{"id": secrets.token_hex(13), "title": x, "vault": {"name": so.item_vault(x, "soak")}}
                                       for x in so.all_vault_item_titles("soak")]))
            r = subprocess.run([sys.executable, str(HERE / "soak_outputs.py"), "fill-op-refs", str(o), str(lst)],
                               capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn("op refs filled: 7", r.stdout)
            self.assertRegex(json.loads(o.read_text())["op"]["identity_mldsa_token"], r"^op://citrate-soak/[0-9a-f]{26}/jwks_pq_json$")


if __name__ == "__main__":
    unittest.main(verbosity=1)
