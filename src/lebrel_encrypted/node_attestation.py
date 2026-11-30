"""Hardware attestation of Lebrel's own node, verified in your process before a request is encrypted to it.

Lebrel's own models are served by a node inside an Intel TDX confidential VM with its graphics cards in
confidential mode. The key a request is encrypted to is born in that machine's memory. Lebrel signs the document
that names the key, but a signature is Lebrel's word: this module asks the machine itself. Before the client
encrypts, it takes the node's attestation document and checks, here, with the same steps as the page
https://lebrel.ai/verify (lib/node-attestation.ts of the site) and the node's own ``phala/verify_attestation.py``:

1. The TDX quote's report data equals ``SHA-512("lebrel-node-attestation-v1" || L(signing key id) ||
   L(encryption key id) || L(release) || L(pinned release) || L(nonce))``, each ``L`` one byte of length and then
   the field: the quote was made for the key this client is about to encrypt to, for the key answers are signed
   with, and for the release that runs.
2. The event log replays into the registers the quote carries, and every runtime event recomputes from its
   payload. Only the events the system wrote while it started (up to ``system-ready``) are believed.
3. The system that wrote that log is one these machines are known to run (``PINNED_NODE_SYSTEMS``: values
   observed on Lebrel's machines, measured by the processor before any program of Lebrel's ran), with its disk
   encrypted and its keys from the pinned key service.
4. The app and the compose it was started with are ones this release knows (``PINNED_NODE_APPS``,
   ``PINNED_NODE_COMPOSES``); ``mr_config_id`` recomputes from them; the app manifest in the document hashes to
   the measured compose and its compose file pins the release the document names as pinned.
5. The release that runs is the one that compose pins, or one this client knows (``PINNED_NODE_RELEASES``). A
   node can take a release while it runs, from whoever holds its release key, which is Lebrel: a client that did
   not check which release runs would be trusting Lebrel again. Pass ``allowed_releases=None`` to leave it
   unchecked (then ``release_pinned`` is reported as not checked).
6. The graphics cards are in confidential mode with debugging closed, as the measured system found them.
7. Intel's signature chain over the quote and the platform's TCB status (``dcap-qvl``, installed with
   ``lebrel-encrypted[attestation]``); without it the chain is not checked and the client refuses unless told
   to proceed.

What a verified result says: the key the client encrypts to is held by a machine of genuine Intel TDX hardware
that was started with exactly that compose and runs exactly that release. What it does not say: that the key
answers are signed with exists nowhere else (it is handed to the machine sealed, and Lebrel keeps it), nor what
a release does beyond its digest (read the release to know).

The document is the one the machine shares with every asker (no nonce): the encryption key is born in the
machine, so a quote that binds it is a quote of the machine that holds it, whenever it was made.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from typing import Any, Dict, Iterable, List, Optional, Tuple

from .attestation import AttestationError, Check, _chain, event_digest, td_report

SCHEME = "lebrel-node-attestation-v1"
MAX_DOCUMENT_BYTES = 2 * 1024 * 1024
_READY = "system-ready"
_ID = re.compile(r"[0-9a-f]{64}\Z")
_PINNED_RELEASE_LINE = re.compile(r"\s*- LEBREL_RELEASE_SHA256=([0-9a-f]{64})\s*\Z")

# The systems Lebrel's machines run, as the processor measured them before anything of Lebrel's ran: values
# OBSERVED on the quotes of those machines (Phala's dstack image for its GPU hosts), not an independent rebuild of
# the image; and the key service the system takes its keys from. The same rows as the site's PINNED_NODE_SYSTEMS.
PINNED_NODE_SYSTEMS: Tuple[Dict[str, str], ...] = (
    {
        "name": "dstack 0.6.4, four B300 (Phala usw17), since 18 November 2026",
        "mr_td": "83baf004a06c83f6371d4d9e19c8bb1ead734ba7696e56d6b52271011394a6f24efecc27af3b5c1da41594dbfa706e97",
        "rtmr0": "6051e080ac867e28ce37018ed20ebff3b1261b7a76ae3818117173b35508a701cc9d6bbfeab536788281f0648338ef99",
        "rtmr1": "0d390cdff163d981adbe90bb1d3666463be9de93a83de9b09ad0fe233974fdddc475731ba40d0bdc523efe8887cf82b8",
        "rtmr2": "df939336955fec7a8d316b4ee4fe7b7e0810194c6911aa61c559882ad17984bfb4a7fc7c3112d25a4968f23bd6b907be",
        "kms_id": ("3059301306072a8648ce3d020106082a8648ce3d03010703420004e8e325a477b0bf22800dc927a46c68638938d283fe73d1"
                   "f9028eeac7028193f3470122193875f598b7addc503e534712ab437b4120776bbac32ddf8897f844ee"),
    },
)

# Lebrel's node apps on Phala Cloud (dstack).
PINNED_NODE_APPS: Tuple[str, ...] = (
    "080d390e81bc74c3662e32202c91039b538a0606",  # the node that serves since 19 November 2026
)

# The composes Lebrel's node is started with (SHA-256 of the app manifest the machine measures), newest first.
PINNED_NODE_COMPOSES: Tuple[str, ...] = (
    "52111e52258bee2526d83cbd4662eee0bab42664458b650cc05bb6108d7ef725",  # pins node release 2296695f…; started 19 November 2026
)

# The node releases taken while running that this client knows (the release a compose pins needs no row here).
PINNED_NODE_RELEASES: Tuple[str, ...] = (
    "54b3e95fb8b6348fe6b148ab665b301ea60f04d6766764dc4c21b322a98ff990",  # 27 November 2026: images at the encrypted entrance
    "497a1a8dfe7ae07105fab141e709a9de39621904063cbde0abf6d0c9ba406e00",  # 29 November 2026: the entrance keeps an answer that waits open, the gateway serves those who pay first
    "a71f06915c1edbd8510f6de8fc2cf1a96ecbb59e5551cd17cb5c9b29d42d585b",  # 30 November 2026, first step: the node takes the hub's turns; the entrance counts what reaches it without the platform's mark; the gateway that can order a full node by level
    "8047dee132ad852bf66c6c5ea25d54c5077b0913bc1536beaebd0791acb6314b",  # 30 November 2026, second step: the supervisor that takes releases without stopping anyone; a full node orders requests and pictures by level
)


@dataclass(frozen=True)
class AttestedNode:
    """What a verified attestation says about the node: the keys the quote binds and what the machine runs."""
    signing_key_id: str
    encryption_key_id: str
    app_id: str
    compose_hash: str
    instance_id: str
    release: str
    pinned_release: str
    chain_checked: bool
    checks: Tuple[Check, ...]


def report_data(signing_key_id: bytes, encryption_key_id: bytes, release: bytes, pinned_release: bytes, nonce: bytes) -> bytes:
    """What the quote's report data must equal: the scheme, then each field behind its one-byte length."""
    digest = hashlib.sha512(SCHEME.encode())
    for field in (signing_key_id, encryption_key_id, release, pinned_release, nonce):
        digest.update(bytes([len(field)]) + field)
    return digest.digest()


def _events(log: Any) -> List[Dict[str, Any]]:
    if isinstance(log, str):
        log = json.loads(log)
    if not isinstance(log, list) or len(log) > 4096:
        raise AttestationError("no event log")
    out: List[Dict[str, Any]] = []
    for entry in log:
        if not isinstance(entry, dict):
            raise AttestationError("event log malformed")
        imr, kind = entry.get("imr"), entry.get("event_type", 0)
        digest = str(entry.get("digest", "")).lower()
        if type(imr) is not int or not 0 <= imr <= 3 or type(kind) is not int or not 0 <= kind <= 0xFFFFFFFF or len(digest) != 96:
            raise AttestationError("event log malformed")
        bytes.fromhex(digest)
        out.append({"imr": imr, "event_type": kind, "event": entry.get("event") if isinstance(entry.get("event"), str) else "",
                    "event_payload": entry.get("event_payload") if isinstance(entry.get("event_payload"), str) else "", "digest": digest})
    return out


def _started(log: List[Dict[str, Any]]) -> Optional[List[Dict[str, Any]]]:
    """The events the system wrote while it started: the runtime register's, up to its ``system-ready``."""
    runtime = [event for event in log if event["imr"] == 3]
    for index, event in enumerate(runtime):
        if event["event"] == _READY:
            return runtime[: index + 1]
    return None


def _payload(boot: List[Dict[str, Any]], name: str) -> Optional[str]:
    found = [event for event in boot if event["event"] == name]
    return found[0]["event_payload"].lower() if len(found) == 1 else None


def _payload_text(boot: List[Dict[str, Any]], name: str) -> Optional[str]:
    payload = _payload(boot, name)
    if payload is None:
        return None
    try:
        return bytes.fromhex(payload).decode("utf-8")
    except (ValueError, UnicodeDecodeError):
        return None


def _record(text: Optional[str]) -> Optional[Dict[str, Any]]:
    if text is None:
        return None
    try:
        value = json.loads(text)
    except ValueError:
        return None
    return value if isinstance(value, dict) else None


def _config_id(app_id: str, compose: str, instance: str, provider: Dict[str, Any], gpu_policy: Optional[str]) -> bytes:
    record: Dict[str, Any] = {"app_id": app_id, "compose_hash": compose, "init_script_hashes": [], "instance_id": instance,
                              "key_provider": provider.get("name"), "key_provider_id": provider.get("id"), "version": 3}
    if gpu_policy is not None:
        record["gpu_policy_hash"] = gpu_policy
    canonical = json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    return (b"\x03" + hashlib.sha256(b"dstack-mr-config-v3:" + b"\x00" + canonical).digest()).ljust(48, b"\x00")


def verify_node_attestation(
    document: Dict[str, Any],
    *,
    signing_key_id: str,
    encryption_key_id: str,
    nonce: bytes = b"",
    allow_unverified_chain: bool = False,
    systems: Iterable[Dict[str, str]] = PINNED_NODE_SYSTEMS,
    apps: Iterable[str] = PINNED_NODE_APPS,
    composes: Iterable[str] = PINNED_NODE_COMPOSES,
    allowed_releases: Optional[Iterable[str]] = PINNED_NODE_RELEASES,
) -> AttestedNode:
    """Verifies the node's attestation document for the key about to be encrypted to; raises AttestationError otherwise.

    ``signing_key_id`` is the id of the key this client pins; ``encryption_key_id`` the id of the key configuration
    it is about to encrypt to, taken from the node's signed key document.
    """
    checks: List[Check] = []

    def check(id_: str, ok: bool, detail: str) -> None:
        checks.append(Check(id_, bool(ok), detail))
        if not ok:
            raise AttestationError(f"{id_}: {detail}")

    try:
        if not isinstance(document, dict) or document.get("scheme") != SCHEME:
            raise AttestationError("the document is not a node attestation this client knows")
        if not _ID.match(signing_key_id) or not _ID.match(encryption_key_id) or len(nonce) > 32:
            raise AttestationError("no usable keys to check the document against")
        quote = bytes.fromhex(str(document.get("quote", "")))
        report = td_report(quote)
        release = bytes.fromhex(str(document.get("release_sha256", "")))
        pinned_release = bytes.fromhex(str(document.get("pinned_release_sha256", "")))
        if len(release) != 32 or len(pinned_release) != 32:
            raise AttestationError("the document names no release")
        expected = report_data(bytes.fromhex(signing_key_id), bytes.fromhex(encryption_key_id), release, pinned_release, nonce)
        check("binding", report["report_data"] == expected and document.get("signing_key_id") == signing_key_id and document.get("encryption_key_id") == encryption_key_id,
              "the quote binds the key this client encrypts to, Lebrel's signing key and the release that runs")

        log = _events(document.get("event_log"))
        registers = {index: bytes(48) for index in range(4)}
        sound = True
        for event in log:
            stated = bytes.fromhex(event["digest"])
            if event["imr"] == 3 and event_digest(event) != stated:
                sound = False
            registers[event["imr"]] = hashlib.sha384(registers[event["imr"]] + stated).digest()
        boot = _started(log)
        check("log", sound and boot is not None and all(registers[index] == report[f"rtmr{index}"] for index in range(4)),
              f"{len(log)} measured events replay into the quote")
        assert boot is not None

        provider = _record(_payload_text(boot, "key-provider"))
        system = next((known for known in systems if all(report[field].hex() == known[field] for field in ("mr_td", "rtmr0", "rtmr1", "rtmr2"))), None)
        check("system", system is not None and provider is not None and provider.get("name") == "kms" and isinstance(provider.get("id"), str)
              and provider["id"].lower() == system["kms_id"] and _payload_text(boot, "storage-encrypted") == "1",
              "the system these machines are known to run, its disk encrypted and its keys from the pinned key service")
        assert provider is not None

        app_id, compose, instance = _payload(boot, "app-id"), _payload(boot, "compose-hash"), _payload(boot, "instance-id")
        info = document.get("info") if isinstance(document.get("info"), dict) else {}
        tcb = info.get("tcb_info")
        tcb = _record(tcb) if isinstance(tcb, str) else tcb if isinstance(tcb, dict) else None
        manifest_text = tcb.get("app_compose") if tcb and isinstance(tcb.get("app_compose"), str) else ""
        known_apps = {str(value).lower() for value in apps}
        known_composes = {str(value).lower() for value in composes}
        check("app", app_id is not None and app_id in known_apps, f"measured app {app_id}")
        check("compose", compose is not None and compose in known_composes,
              f"measured compose {compose} is one this client knows" if compose in known_composes
              else f"measured compose {compose} is not one this client knows: upgrade lebrel-encrypted")
        assert app_id is not None and compose is not None
        check("mr_config_id", instance is not None and report["mr_config_id"] == _config_id(app_id, compose, instance or "", provider, _payload(boot, "gpu-policy-hash")),
              "recomputes from the measured app, compose, instance, key service and GPU policy")
        manifest = _record(manifest_text) if hashlib.sha256(manifest_text.encode()).hexdigest() == compose else None
        compose_file = manifest.get("docker_compose_file") if manifest and isinstance(manifest.get("docker_compose_file"), str) else ""
        pins = [match.group(1) for line in compose_file.split("\n") if len(line) <= 200 for match in [_PINNED_RELEASE_LINE.match(line)] if match]
        check("pinned_release", len(pins) == 1 and pins[0] == pinned_release.hex(), f"the measured compose pins release {pinned_release.hex()}")

        running = release.hex()
        if running == pinned_release.hex():
            checks.append(Check("release_pinned", True, f"runs release {running}, the one its compose pins"))
        elif allowed_releases is None:
            checks.append(Check("release_pinned", False, f"not checked: runs release {running}, taken while running, and no list of releases was given"))
        else:
            known = {str(value).lower() for value in allowed_releases}
            check("release_pinned", running in known,
                  f"runs release {running}, taken while running, one this client knows" if running in known
                  else f"runs release {running}, taken while running, which this client does not know: upgrade lebrel-encrypted")

        cards = _record(_payload_text(boot, "gpu-attestation")) or {}
        devices = cards.get("devices")
        check("cards", type(devices) is int and devices > 0 and cards.get("cc_mode") == "on" and cards.get("devtools") is False
              and cards.get("dbgstat") == "disabled" and cards.get("secboot") is True,
              f"{devices} graphics cards in confidential mode, debugging closed, as the machine measured them at start")

        chain, detail = _chain(quote)
        if chain is None:
            checks.append(Check("intel_chain", False, detail))
            if not allow_unverified_chain:
                raise AttestationError("Intel's chain was not checked: " + detail)
        else:
            check("intel_chain", chain, detail)
        return AttestedNode(signing_key_id, encryption_key_id, app_id, compose, str(instance), running, pinned_release.hex(), chain is True, tuple(checks))
    except AttestationError:
        raise
    except (ValueError, TypeError, KeyError, AssertionError):
        raise AttestationError("the attestation document is malformed") from None
