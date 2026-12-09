#!/usr/bin/env python3
"""The soak key sitting's outputs (owner round 7 items 4 and 8), called by pq-key-ceremony.sh
--profile soak on the OFFLINE ceremony machine, and once more online to fill op:// refs.

  soak_outputs.py public  <public.json> <new outputs file> --kind soak|practice
      Writes soak-ceremony-outputs.json: PUBLIC halves only, in the shape of the cutover
      ceremony_outputs template (~/citrate-swarm/cutover/ceremony_outputs.template.json) plus the
      genesis builder's allocation inputs (TOK1B_HOLDERS_JSON, TOK1B_PAYMASTER_SPONSOR_PK_HASH).
  soak_outputs.py secrets <ceremony dir> --kind soak|practice
      Writes, next to seeds/ and storage/, the identity host's private identity/jwks-pq.json and
      op-import/<item>.json: one 1Password SECURE_NOTE template per vault item (concealed fields
      only), plus op-import.verify.tsv (sha256 of each field value, never a value). These are
      SECRET and live only on the offline media.
  soak_outputs.py fill-op-refs <outputs file> <op item list JSON>
      Online, after the import: reads `op item list --vault <vault> --format json` (ids and
      titles only; a listing that carries field values is refused) and writes the op://
      refs BY ITEM ID into the outputs file. Prints counts, never a value.

Standard library only (the ceremony machine is offline). Never prints key material.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import sys
from pathlib import Path

FORMAT = "citrate soak ceremony outputs v1"

# The 18 factory PQAccounts block 0 commits (citrate-chain #561/#566: Tok1bCeremony holders,
# core/economics tok1b_block0 ROLE_LABELS / PRODUCER_LABELS / TEAM_VESTING_BENEFICIARY_LABEL).
# Order is fixed: it is the order of TOK1B_HOLDERS_JSON.
SOAK_HOLDER_LABELS = (
    "RESERVE_A", "RESERVE_B", "RESERVE_C",
    "beneficiary:TeamVesting",
    "role:Guardian", "role:Emergency", "role:Orchestrator", "role:InitialAttestor",
    "role:PaymasterOwner", "role:FLCoordinator", "role:FLCommitter",
    "producer:0", "producer:1", "producer:2", "producer:3", "producer:4", "producer:5", "producer:6",
)
# Every host that runs a 40204 node gets its own at-rest key (CITRATE_STORAGE_KEY_FILE).
SOAK_STORAGE_HOSTS = tuple(f"citrate-prod-{i}" for i in range(1, 8)) + (
    "citrate-rpc-1-public", "citrate-boot-1", "citrate-boot-2", "citrate-boot-3")
# Producer host -> its coinbase PQAccount label (the index IS the producer index in the book).
PRODUCER_HOSTS = {f"citrate-prod-{i}": f"producer:{i - 1}" for i in range(1, 8)}

K3_SIGNERS, K3_GUARDIANS = 5, 3
K3_THRESHOLD, K3_GUARDIAN_THRESHOLD, K3_RECOVERY_DELAY_S = 3, 2, 14 * 86400
MODE_HYBRID = 1  # PQAccount.Mode.HYBRID
# Lead decision 2026-12-09T12:39:58Z (2): role:InitialAttestor is a hybrid PQAccount with ONE
# signer pair (threshold 1) = the identity service's SBT attestor key (identity#87), so the
# service can send mintByAttestor alone. Contained: it can only mint SBTs, sponsored and
# rate-limited, one per person tag. Guardians stay 3 hybrid pairs, 2 of 3.
ATTESTOR_LABEL = "role:InitialAttestor"
ATTESTOR_SIGNERS, ATTESTOR_THRESHOLD = 1, 1
# Lead G-16 (owner round 8 item 4, FL payouts ON in the soak): the FL coordinator and the FRL
# committer are OPERATIONAL hot signers, in the soak and the final: one hybrid signer pair each
# (threshold 1), generated here once, stored in 1Password and loaded on the FL host by op://
# only. Limited authority: no admin role on any contract (owners/admins stay with the
# governance timelock or role PQAccounts), they only call commit/payout, and their gas comes
# from the paymaster (no large SALT balance). The owner may change the final custody later.
FL_COORDINATOR_LABEL, FL_COMMITTER_LABEL = "role:FLCoordinator", "role:FLCommitter"
FL_CUSTODY = ("hot, limited authority: one signer pair in the dedicated FL vault, loaded on the FL host by "
              "op:// only through a service account scoped to that vault alone; commit/payout calls only, "
              "no admin role, gas via the paymaster; unfunded at genesis (a WorkMarket bond is posted during "
              "the soak by a governance-approved Treasury transfer)")
HOT_SIGNER_LABELS = (ATTESTOR_LABEL, FL_COORDINATOR_LABEL, FL_COMMITTER_LABEL)


def signer_policy(label: str) -> tuple[int, int]:
    """(signer pairs, threshold) of a soak holder: 1-of-1 for the hot signers, else 3-of-5."""
    return (ATTESTOR_SIGNERS, ATTESTOR_THRESHOLD) if label in HOT_SIGNER_LABELS else (K3_SIGNERS, K3_THRESHOLD)


# The KYC dedup HMAC key (lead decision (1)): 32 CSPRNG bytes, seeds/kyc-dedup-hmac.seed; the
# identity host reads it as a 0400 file (identity#88 KYC_DEDUP_KEY_REF=file:///...).
DEDUP_SEED = "kyc-dedup-hmac"
# identity/ files for the identity host, 0400: file name -> seed name.
IDENTITY_HOST_FILES = {
    "kyc-dedup.key": DEDUP_SEED,
    "sbt-attestor-mldsa.seed": "k3-role-initialattestor-signer-1-ml-dsa-65",
    "sbt-attestor-secp.key": "k3-role-initialattestor-signer-1-secp256k1",
}


def dedup_key_id(key: bytes) -> str:
    """Public id of the dedup key (a hash, no key material), like the storage key ids."""
    return hashlib.sha256(b"citrate-kyc-dedup-key-id/v1:" + key.hex().encode()).hexdigest()[:32]

# The cutover template's keys (ceremony_outputs.template.json, 2026-12-09). Values this sitting
# does not produce stay null; the GENESIS-NODE lane / go day fill them.
TEMPLATE_OP_KEYS = (
    "treasury_signer_token", "commissary_catalog", "chatbot_relayer", "aa_identity_signer",
    "aa_sponsor_signer", "aa_registrar", "identity_mldsa_token", "treasury_signer",
    "bundler_mnemonic", "faucet", "fl_coordinator_operator", "frl_commit", "chain_read_token")
TEMPLATE_NODE_KEYS = ("validator_activation_height", "block_v2", "genesis_profile", "bootnodes",
                      "chain_rev", "gen_name", "consensus_fingerprint")

MLDSA65_PK = 1952
OP_ITEM_ID = re.compile(r"^[a-z0-9]{26}$")


class Refused(Exception):
    pass


def slug(label: str) -> str:
    s = label.lower().replace(":", "-").replace("_", "-")
    if not re.fullmatch(r"[a-z][a-z0-9-]{0,47}", s):
        raise Refused(f"label {label!r} has no file-safe slug")
    return s


def vault_name(kind: str) -> str:
    return {"soak": "citrate-soak", "practice": "citrate-soak-practice"}[_kind(kind)]


def fl_vault_name(kind: str) -> str:
    """The DEDICATED vault of the two FL signer pairs (REVIEWER-C2 / lead): the FL host's
    service account is scoped to this vault alone, so a compromised FL host reaches no other
    soak secret. The final ceremony uses citrate-final-fl the same way."""
    return {"soak": "citrate-soak-fl", "practice": "citrate-soak-fl-practice"}[_kind(kind)]


# The FL vault's items: role -> its label (titles soak-fl-<role>-signer).
FL_SIGNER_ITEMS = {"coordinator": "role:FLCoordinator", "committer": "role:FLCommitter"}


# Items of the FL vault that the kit never holds: soak-op-import.sh COPIES them, by op://
# reference, from an existing 1Password item (lead: the FL sender's BUNDLER_API_KEY, since its
# service account reads only the FL vault). name -> (field, op key).
FL_COPIED_ITEMS = {"fl-bundler-api-key": ("credential", "fl_bundler_api_key")}


def item_vault(title: str, kind: str) -> str:
    """The vault of an item: the FL vault for the two FL signer items and the copied items,
    else the main one."""
    fl = {_title(kind, f"fl-{r}-signer") for r in FL_SIGNER_ITEMS} | {_title(kind, n) for n in FL_COPIED_ITEMS}
    return fl_vault_name(kind) if title in fl else vault_name(kind)


def _kind(kind: str) -> str:
    if kind not in ("soak", "practice"):
        raise Refused(f"kind must be soak or practice, not {kind!r}")
    return kind


def _title(kind: str, name: str) -> str:
    return ("soak-" if _kind(kind) == "soak" else "practice-soak-") + name


def user_salt(label: str, kind: str) -> str:
    """The CREATE2 user salt of a holder: public and deterministic, distinct per run kind."""
    return "0x" + hashlib.sha256(f"citrate-{_kind(kind)}/pqaccount-user-salt/v1:{label}".encode()).hexdigest()


def identity_kid(pk: bytes, kind: str) -> str:
    return f"citrate-{_kind(kind)}-pq-{hashlib.sha256(pk).hexdigest()[:16]}"


def b64url(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).decode().rstrip("=")


def _items(kind: str) -> list[tuple[str, str, list[tuple[str, tuple]]]]:
    """(title, public note, [(field label, source)]) for every vault item; source is
    ("seed", <seed name>) | ("storage", <host>) | ("jwks",)."""
    its = [
        (_title(kind, "release-updater"), "0.6.0 updater feed signing pair (release-sign update). Pinned: core pq_release_keys.json updater.",
         [("ed25519_seed", ("seed", "updater-ed25519")), ("ml_dsa_65_seed", ("seed", "updater-ml-dsa-65"))]),
        (_title(kind, "release-catalog"), "Store + component catalog signing pair (release-sign catalog). Pinned: core pq_release_keys.json catalog.",
         [("ed25519_seed", ("seed", "catalog-ed25519")), ("ml_dsa_65_seed", ("seed", "catalog-ml-dsa-65"))]),
        (_title(kind, "capsule-ml-dsa-65"), "Capsule fleet signing key (cit-capsule-sign pack). Pinned: agent-runtime BUNDLED_PUBLISHER_PQ_KEY.",
         [("ml_dsa_65_seed", ("seed", "capsule-ml-dsa-65"))]),
        (_title(kind, "kyc-recovery-x-wing"), "KYC escrow recovery key (offline decrypt only). Public: identity KYC_PQ_RECOVERY_PUBKEY.",
         [("x_wing_seed", ("seed", "kyc-recovery-x-wing"))]),
        (_title(kind, "identity-mldsa-token"), "Identity ML-DSA-65 token-signing JWKS for the identity host ONLY (PQ_JWKS_PATH, 0600). Public: IDENTITY_PQ_PIN in every consumer app.",
         [("jwks_pq_json", ("jwks",))]),
        (_title(kind, "paymaster-sponsor-ml-dsa-65"), "Tok1bVerifyingPaymaster sponsor key (sponsorship service). Public: TOK1B_PAYMASTER_SPONSOR_PK_HASH.",
         [("ml_dsa_65_seed", ("seed", "paymaster-sponsor-ml-dsa-65"))]),
        (_title(kind, "kyc-dedup-key"), "KYC dedup HMAC key (256-bit) for the identity host ONLY (KYC_DEDUP_KEY_REF file, 0400). Public: identity.kyc_dedup_key_id.",
         [("hmac_key", ("seed", DEDUP_SEED))]),
    ]
    for lab in SOAK_HOLDER_LABELS:
        s = slug(lab)
        fields = []
        n_signers, thr = signer_policy(lab)
        fl_hot = lab in (FL_COORDINATOR_LABEL, FL_COMMITTER_LABEL)
        # The FL signer pairs go to the dedicated FL vault (below), never into this item.
        for i in range(1, 0 if fl_hot else n_signers + 1):
            fields += [(f"signer_{i}_ml_dsa_65_seed", ("seed", f"k3-{s}-signer-{i}-ml-dsa-65")),
                       (f"signer_{i}_secp256k1_seed", ("seed", f"k3-{s}-signer-{i}-secp256k1"))]
        for j in range(1, K3_GUARDIANS + 1):
            fields += [(f"guardian_{j}_ml_dsa_65_seed", ("seed", f"k3-{s}-guardian-{j}-ml-dsa-65")),
                       (f"guardian_{j}_secp256k1_seed", ("seed", f"k3-{s}-guardian-{j}-secp256k1"))]
        if lab == ATTESTOR_LABEL:
            what = "1 hybrid signer pair (threshold 1) = the identity service's SBT attestor key (0400 files on the identity host)"
        elif fl_hot:
            what = f"guardians only here; its 1 hybrid signer pair (threshold 1) is in vault {fl_vault_name(kind)}"
        else:
            what = f"{n_signers} hybrid signer pairs ({thr} of {n_signers})"
        its.append((_title(kind, f"k3-{s}"), f"PQAccount {lab}: {what} + 3 hybrid guardian pairs (2 of 3), 14-day recovery.", fields))
    for r, lab in FL_SIGNER_ITEMS.items():
        s = slug(lab)
        its.append((_title(kind, f"fl-{r}-signer"), f"PQAccount {lab} signer 1 ({FL_CUSTODY}).",
                    [("ml_dsa_65_seed", ("seed", f"k3-{s}-signer-1-ml-dsa-65")),
                     ("secp256k1_seed", ("seed", f"k3-{s}-signer-1-secp256k1"))]))
    its.append((_title(kind, "storage-keys"), "Node at-rest keys (CITRATE_STORAGE_KEY_FILE, 0600), one field per host.",
                [(h.replace("-", "_"), ("storage", h)) for h in SOAK_STORAGE_HOSTS]))
    return its


def vault_item_titles(kind: str) -> list[str]:
    """Titles of the items the kit writes templates for."""
    return [t for t, _, _ in _items(kind)]


def all_vault_item_titles(kind: str) -> list[str]:
    """Every item the vaults hold after the import: the kit's + the copied ones."""
    return vault_item_titles(kind) + [_title(kind, n) for n in FL_COPIED_ITEMS]


# op key of the cutover template -> (item name, field) this sitting creates.
OP_ITEMS = {
    "identity_mldsa_token": ("identity-mldsa-token", "jwks_pq_json"),
    "aa_sponsor_signer": ("paymaster-sponsor-ml-dsa-65", "ml_dsa_65_seed"),
    # The FL host's two hot signers (G-16): both halves of each, by op:// (cutover CUT-185/186).
    "fl_coordinator_operator": ("fl-coordinator-signer", "ml_dsa_65_seed"),
    "fl_coordinator_operator_cosigner": ("fl-coordinator-signer", "secp256k1_seed"),
    "frl_commit": ("fl-committer-signer", "ml_dsa_65_seed"),
    "frl_commit_cosigner": ("fl-committer-signer", "secp256k1_seed"),
    **{op_key: (name, field) for name, (field, op_key) in FL_COPIED_ITEMS.items()},
}


def _hexlen(v, n: int, what: str) -> str:
    if not isinstance(v, str) or not re.fullmatch(r"[0-9a-f]+", v) or len(v) != 2 * n:
        raise Refused(f"{what}: not {n} bytes of lower-case hex")
    return v


def _addr(v, what: str) -> str:
    if not isinstance(v, str) or not re.fullmatch(r"0x[0-9a-f]{40}", v):
        raise Refused(f"{what}: not a lower-case 0x address")
    return v


def _holder(label: str, a: dict, kind: str) -> dict:
    n_signers, thr = signer_policy(label)
    if (a.get("mode"), a.get("threshold"), a.get("guardian_threshold"), a.get("recovery_delay_s")) != (
            "hybrid", thr, K3_GUARDIAN_THRESHOLD, K3_RECOVERY_DELAY_S):
        raise Refused(f"{label}: policy is not hybrid {thr}-of-{n_signers} / 2-of-3 / 14 days")
    sig, gua = a.get("signers") or [], a.get("guardians") or []
    if [s.get("index") for s in sig] != list(range(1, n_signers + 1)) or \
            [g.get("index") for g in gua] != list(range(1, K3_GUARDIANS + 1)):
        raise Refused(f"{label}: want {n_signers} signers and 3 guardians")

    def pair(p, what):
        _hexlen(p["pq"]["ml_dsa_65"], MLDSA65_PK, f"{what} ML-DSA-65")
        h = "0x" + _hexlen(p["pq"]["keccak256"], 32, f"{what} keccak256")
        _hexlen(p["classical"]["secp256k1"], 65, f"{what} secp256k1")
        return h, _addr(p["classical"]["address"], f"{what} address")

    s_pairs = sorted(pair(s, f"{label} signer {s['index']}") for s in sig)
    g_pairs = sorted(pair(g, f"{label} guardian {g['index']}") for g in gua)
    return {
        "label": label,
        "userSalt": user_salt(label, kind),
        "signers": [h for h, _ in s_pairs],
        "signerCosigners": [c for _, c in s_pairs],
        "threshold": thr,
        "mode": MODE_HYBRID,
        "guardians": [h for h, _ in g_pairs],
        "guardianCosigners": [c for _, c in g_pairs],
        "guardianThreshold": K3_GUARDIAN_THRESHOLD,
        "recoveryDelay": K3_RECOVERY_DELAY_S,
    }


def build_outputs(pub: dict, kind: str, public_sha256: str) -> dict:
    """The public outputs file from public.json. Refuses a missing role or any reused key."""
    _kind(kind)
    rk = pub.get("core_pq_release_keys") or {}
    for role in ("updater", "catalog"):
        _hexlen((rk.get(role) or {}).get("ed25519"), 32, f"{role} ed25519")
        _hexlen((rk.get(role) or {}).get("ml_dsa_65"), MLDSA65_PK, f"{role} ML-DSA-65")
    cap = _hexlen(pub.get("agent_runtime_capsule_ml_dsa_65"), MLDSA65_PK, "capsule ML-DSA-65")
    kyc = pub.get("identity_kyc_pq_recovery_pubkey_b64")
    if not isinstance(kyc, str) or len(base64.b64decode(kyc or "")) != 1216:
        raise Refused("KYC X-Wing public key: not 1216 bytes")
    idpk = bytes.fromhex(_hexlen(pub.get("identity_token_ml_dsa_65"), MLDSA65_PK, "identity token ML-DSA-65"))
    pm = pub.get("paymaster_sponsor_ml_dsa_65") or {}
    pm_pk = _hexlen(pm.get("ml_dsa_65"), MLDSA65_PK, "paymaster sponsor ML-DSA-65")
    pm_h = _hexlen(pm.get("keccak256"), 32, "paymaster sponsor keccak256")
    dedup_id = pub.get("identity_kyc_dedup_key_id")
    if not isinstance(dedup_id, str) or not re.fullmatch(r"[0-9a-f]{32}", dedup_id):
        raise Refused("KYC dedup key id: not 32 lower-case hex characters")

    k3 = pub.get("k3_genesis_accounts") or {}
    if set(k3) != set(SOAK_HOLDER_LABELS):
        miss, extra = sorted(set(SOAK_HOLDER_LABELS) - set(k3)), sorted(set(k3) - set(SOAK_HOLDER_LABELS))
        raise Refused(f"PQAccount roles: missing {miss}, unexpected {extra}")
    holders = [_holder(lab, k3[lab], kind) for lab in SOAK_HOLDER_LABELS]
    att = k3[ATTESTOR_LABEL]["signers"][0]

    def hot(label: str) -> dict:
        sg = k3[label]["signers"][0]
        return {"account_label": label, "signer_index": 0, "ml_dsa_65_keccak256": "0x" + sg["pq"]["keccak256"],
                "cosigner": sg["classical"]["address"], "custody": FL_CUSTODY,
                "vault": fl_vault_name(kind), "funded_at_genesis": False}

    # Every key in the sitting is its own: no ML-DSA key, no classical key reused anywhere.
    pq_keys = [rk["updater"]["ml_dsa_65"], rk["catalog"]["ml_dsa_65"], cap, idpk.hex(), pm_pk]
    classical = []
    for lab in SOAK_HOLDER_LABELS:
        for p in k3[lab]["signers"] + k3[lab]["guardians"]:
            pq_keys.append(p["pq"]["ml_dsa_65"])
            classical += [p["classical"]["secp256k1"], p["classical"]["address"]]
    if len(set(pq_keys)) != len(pq_keys):
        raise Refused("an ML-DSA-65 key is reused across roles")
    if len(set(classical)) != len(classical):
        raise Refused("a secp256k1 key is reused across signers or guardians")
    if rk["updater"]["ed25519"] == rk["catalog"]["ed25519"]:
        raise Refused("updater and catalog Ed25519 keys collide")

    ids = pub.get("producer_storage_key_ids") or {}
    if set(ids) != set(SOAK_STORAGE_HOSTS):
        raise Refused("storage keys: not exactly the soak node hosts")

    kid = identity_kid(idpk, kind)
    vault = vault_name(kind)
    out = {
        "_comment": ("PUBLIC values and op:// refs (by item ID) only; never a secret value. Written offline by "
                     "pq-key-ceremony.sh --profile soak (citrate-pqc scripts/ceremony). op.* refs are null until "
                     "soak_outputs.py fill-op-refs runs after the 1Password import; node.* and validators.*.coinbase "
                     "are filled by the genesis lanes (TOK1B_HOLDERS_OUT / GENESIS-NODE)."),
        "format": FORMAT,
        "ceremony_kind": kind,
        "public_json_sha256": public_sha256,
        "vault": vault,
        "op": {k: None for k in TEMPLATE_OP_KEYS + tuple(k for k in OP_ITEMS if k not in TEMPLATE_OP_KEYS)},
        "vaults": {"main": vault, "fl": fl_vault_name(kind)},
        "_op_items": {k: {"vault": item_vault(_title(kind, n), kind), "title": _title(kind, n), "field": f}
                      for k, (n, f) in OP_ITEMS.items()},
        "vault_items": [{"title": t, "vault": item_vault(t, kind), "fields": [f for f, _ in fs], "id": None}
                        for t, _, fs in _items(kind)]
        + [{"title": _title(kind, n), "vault": fl_vault_name(kind), "fields": [f], "id": None, "copied": True}
           for n, (f, _) in FL_COPIED_ITEMS.items()],
        # Addresses come from TOK1B_HOLDERS_OUT after the ceremony deploy (labels in `fl`).
        "holders": {"grant_owner": None, "fl_coordinator": None, "fl_frl_committer": None, "initial_attestor": None},
        # role:InitialAttestor's createAccount data from the ceremony book (cutover: SBT_ATTESTOR_FACTORY_DATA).
        "holders_factory_data": {"initial_attestor": None},
        "fl": {"coordinator": hot(FL_COORDINATOR_LABEL), "committer": hot(FL_COMMITTER_LABEL)},
        "identity": {
            "mldsa_kid": kid,
            "mldsa_pub": b64url(idpk),
            "pq_pin": f"{kid}:{b64url(idpk)}",
            "kyc_pq_recovery_pubkey_b64": kyc,
            "kyc_dedup_key_id": dedup_id,
            # identity#87: SBT_ATTESTOR_ACCOUNT = the factory address of this holder (book),
            # signer slot 0 (its only signer) = the 0400 seed files on the identity host.
            "sbt_attestor": {
                "account_label": ATTESTOR_LABEL,
                "signer_index": 0,
                "ml_dsa_65_keccak256": "0x" + att["pq"]["keccak256"],
                "cosigner": att["classical"]["address"],
            },
        },
        "models": {"gemma4_e4b": None},
        "node": {k: None for k in TEMPLATE_NODE_KEYS},
        "release": {
            "updater_mldsa_pub": rk["updater"]["ml_dsa_65"],
            "catalog_mldsa_pub": rk["catalog"]["ml_dsa_65"],
            "capsule_mldsa_pub": cap,
            "core_pq_release_keys": rk,
        },
        "validators": {h: {"coinbase": None, "coinbase_label": lab} for h, lab in PRODUCER_HOSTS.items()},
        "allocation": {
            "TOK1B_HOLDERS_JSON": {"holders": holders},
            "TOK1B_PAYMASTER_SPONSOR_PK_HASH": "0x" + pm_h,
            "paymaster_sponsor_ml_dsa_65": pm_pk,
        },
        "producer_storage_key_ids": dict(ids),
    }
    return out


def dumps(d: dict) -> str:
    return json.dumps(d, indent=1, sort_keys=True) + "\n"


def canonical(d: dict) -> dict:
    return json.loads(dumps(d))


def _new_file(path: Path, text: str, mode: int) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    with os.fdopen(fd, "w") as f:
        f.write(text)
    os.chmod(path, mode)


def write_secrets(ceremony_dir: Path, kind: str) -> None:
    """identity/jwks-pq.json and op-import/*.json (+ op-import.verify.tsv), owner-only, never
    overwriting. Refuses when any source seed or storage key is missing or malformed."""
    d = Path(ceremony_dir)
    pub = json.loads((d / "public.json").read_text())
    idpk = bytes.fromhex(_hexlen(pub.get("identity_token_ml_dsa_65"), MLDSA65_PK, "identity token ML-DSA-65"))

    def seed(name: str) -> bytes:
        p = d / "seeds" / f"{name}.seed"
        if not p.is_file():
            raise Refused(f"missing seed {name}")
        b = p.read_bytes()
        if len(b) != 32:
            raise Refused(f"seed {name} is not 32 bytes")
        return b

    def storage(host: str) -> str:
        p = d / "storage" / f"{host}.key"
        if not p.is_file():
            raise Refused(f"missing storage key for {host}")
        v = p.read_text().strip()
        if not re.fullmatch(r"[0-9a-f]{64}", v):
            raise Refused(f"storage key for {host} is malformed")
        return v

    if dedup_key_id(seed(DEDUP_SEED)) != pub.get("identity_kyc_dedup_key_id"):
        raise Refused("the KYC dedup key does not match identity_kyc_dedup_key_id in public.json")
    host_files = {f: seed(n) for f, n in IDENTITY_HOST_FILES.items()}
    jwks = {"keys": [{"kty": "AKP", "alg": "ML-DSA-65", "use": "sig", "kid": identity_kid(idpk, kind),
                      "pub": b64url(idpk), "priv": b64url(seed("identity-token-ml-dsa-65"))}]}
    # Resolve every value first: nothing is written unless the whole set is complete.
    items = []
    for title, note, fields in _items(kind):
        vals = []
        for label, src in fields:
            if src[0] == "seed":
                v = seed(src[1]).hex()
            elif src[0] == "storage":
                v = storage(src[1])
            else:
                v = json.dumps(jwks, separators=(",", ":"))
            vals.append((label, v))
        items.append((title, note, vals))

    for sub in ("identity", "op-import"):
        os.mkdir(d / sub, 0o700)
    _new_file(d / "identity" / "jwks-pq.json", json.dumps(jwks, indent=2) + "\n", 0o600)
    for f, b in host_files.items():
        fd = os.open(d / "identity" / f, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o400)
        with os.fdopen(fd, "wb") as fh:
            fh.write(b)
        os.chmod(d / "identity" / f, 0o400)
    tsv = []
    for title, note, vals in items:
        tmpl = {"title": title, "category": "SECURE_NOTE", "tags": [vault_name(kind)],
                "fields": [{"id": "notesPlain", "type": "STRING", "purpose": "NOTES", "label": "notesPlain",
                            "value": note}]
                + [{"id": lab, "type": "CONCEALED", "label": lab, "value": v} for lab, v in vals]}
        _new_file(d / "op-import" / f"{title}.json", json.dumps(tmpl, indent=1) + "\n", 0o600)
        tsv += [f"{title}\t{lab}\t{hashlib.sha256(v.encode()).hexdigest()}" for lab, v in vals]
    _new_file(d / "op-import.verify.tsv", "\n".join(tsv) + "\n", 0o600)


def check_routing(out: dict, template_titles: list) -> dict:
    """Before ANY item is created (REVIEWER-C2): every item's vault comes from this code
    (item_vault), and the outputs file must agree with it exactly; the FL vault gets exactly the
    FL signer items plus the copied items (explicitly widened rule). -> {vault: [titles]}."""
    kind = out.get("ceremony_kind")
    _kind(kind)
    main_v, fl_v = vault_name(kind), fl_vault_name(kind)
    if out.get("vault") != main_v or out.get("vaults") != {"main": main_v, "fl": fl_v}:
        raise Refused("outputs file: vault names disagree with the code")
    code = vault_item_titles(kind)
    copied = [_title(kind, n) for n in FL_COPIED_ITEMS]
    if sorted(template_titles) != sorted(code):
        raise Refused("the medium's item templates are not exactly the code's items")
    items = out.get("vault_items") or []
    titles = [i.get("title") for i in items]
    if sorted(titles) != sorted(code + copied) or len(set(titles)) != len(titles):
        raise Refused("outputs file: vault_items are not exactly the code's items")
    routed: dict[str, list[str]] = {main_v: [], fl_v: []}
    for i in items:
        t, want = i["title"], item_vault(i["title"], kind)
        if i.get("vault") != want:
            raise Refused(f"outputs file routes {t} to {i.get('vault')!r}; the code routes it to {want!r}")
        if bool(i.get("copied")) != (t in copied):
            raise Refused(f"outputs file: {t} has the wrong copied flag")
        routed[want].append(t)
    fl_want = {_title(kind, f"fl-{r}-signer") for r in FL_SIGNER_ITEMS} | set(copied)
    if set(routed[fl_v]) != fl_want:
        raise Refused(f"the FL vault would get {sorted(routed[fl_v])}, not exactly {sorted(fl_want)}")
    ops = out.get("_op_items") or {}
    if set(ops) != set(OP_ITEMS):
        raise Refused("outputs file: _op_items are not exactly the code's")
    for k, (n, f) in OP_ITEMS.items():
        t = _title(kind, n)
        if ops[k] != {"vault": item_vault(t, kind), "title": t, "field": f}:
            raise Refused(f"outputs file: op ref {k} disagrees with the code")
    return routed


def fill_op_refs(out: dict, listing: list) -> dict:
    """op:// refs by item ID from an `op item list` listing (ids and titles only)."""
    kind, vault = out.get("ceremony_kind"), out.get("vault")
    if vault != vault_name(kind):
        raise Refused("outputs file: vault and kind disagree")
    if not isinstance(listing, list):
        raise Refused("the op item list is not a JSON list")
    allowed = {vault_name(kind), fl_vault_name(kind)}
    if (out.get("vaults") or {}) != {"main": vault_name(kind), "fl": fl_vault_name(kind)}:
        raise Refused("outputs file: vaults and kind disagree")
    by_title: dict[tuple, list[str]] = {}
    for e in listing:
        if not isinstance(e, dict) or "fields" in e or "sections" in e or "value" in json.dumps(e):
            raise Refused("the op item listing carries field data; use `op item list` (ids and titles only)")
        v = (e.get("vault") or {}).get("name")
        if v not in allowed:
            raise Refused(f"the listing has an item in vault {v!r}, want only {sorted(allowed)}")
        by_title.setdefault((v, e.get("title")), []).append(e.get("id"))
    res = canonical(out)
    want = {(it["vault"], it["title"]) for it in res["vault_items"]}
    stray = sorted(f"{t} in {v}" for v, t in by_title if (v, t) not in want)
    if stray:
        raise Refused(f"items in the wrong vault or unknown: {stray}")
    for it in res["vault_items"]:
        if it["vault"] != item_vault(it["title"], kind):
            raise Refused(f"vault item {it['title']!r}: outputs file names the wrong vault")
        got = by_title.get((it["vault"], it["title"]), [])
        if len(got) != 1:
            raise Refused(f"vault item {it['title']!r}: found {len(got)} in vault {it['vault']}, want exactly 1")
        if not OP_ITEM_ID.fullmatch(got[0] or ""):
            raise Refused(f"vault item {it['title']!r}: not a 26-char item id")
        it["id"] = got[0]
    ids = {it["title"]: it["id"] for it in res["vault_items"]}
    for key, ref in res["_op_items"].items():
        res["op"][key] = f"op://{ref['vault']}/{ids[ref['title']]}/{ref['field']}"
    return res


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("public")
    p.add_argument("public_json", type=Path)
    p.add_argument("out", type=Path)
    p.add_argument("--kind", required=True)
    s = sub.add_parser("secrets")
    s.add_argument("ceremony_dir", type=Path)
    s.add_argument("--kind", required=True)
    c = sub.add_parser("check-routing")
    c.add_argument("outputs", type=Path)
    c.add_argument("templates", type=Path)
    v = sub.add_parser("vault-of")
    v.add_argument("outputs", type=Path)
    v.add_argument("title")
    f = sub.add_parser("fill-op-refs")
    f.add_argument("outputs", type=Path)
    f.add_argument("listing", type=Path)
    a = ap.parse_args(argv)
    try:
        if a.cmd == "public":
            raw = a.public_json.read_bytes()
            out = build_outputs(json.loads(raw), a.kind, hashlib.sha256(raw).hexdigest())
            _new_file(a.out, dumps(out), 0o644)
            print(f"outputs written: {len(out['allocation']['TOK1B_HOLDERS_JSON']['holders'])} PQAccounts, "
                  f"{len(out['vault_items'])} vault items")
        elif a.cmd == "check-routing":
            out = json.loads(a.outputs.read_text())
            tmpl = [json.loads(p.read_text())["title"] for p in sorted(a.templates.glob("*.json"))]
            r = check_routing(out, tmpl)
            print("routing ok: " + ", ".join(f"{len(ts)} items to {v}" for v, ts in r.items()))
        elif a.cmd == "vault-of":
            kind = json.loads(a.outputs.read_text()).get("ceremony_kind")
            if a.title not in all_vault_item_titles(kind):
                raise Refused(f"unknown item {a.title!r}")
            print(item_vault(a.title, kind))
        elif a.cmd == "secrets":
            write_secrets(a.ceremony_dir, a.kind)
            print(f"vault import set written: {len(vault_item_titles(a.kind))} items")
        else:
            res = fill_op_refs(json.loads(a.outputs.read_text()), json.loads(a.listing.read_text()))
            tmp = a.outputs.with_name(a.outputs.name + ".new")
            _new_file(tmp, dumps(res), 0o644)
            os.replace(tmp, a.outputs)
            print(f"vault items matched: {len(res['vault_items'])}; op refs filled: {len(res['_op_items'])}")
    except (Refused, OSError, ValueError, KeyError) as e:
        print(f"refused: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
