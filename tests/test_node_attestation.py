"""The node's hardware attestation, checked before a request is encrypted to Lebrel's own models.

tests/fixtures/node/attestation.json is the document the node gave on 27 November 2026 (the one it shares with
every asker), kept whole: the quote, the event log and the measured app manifest are the machine's own.
"""
import base64
import copy
import hashlib
import json
from pathlib import Path

import httpx
import pytest

from lebrel_encrypted import EncryptionError, Lebrel
from lebrel_encrypted import node_attestation
from lebrel_encrypted.attestation import AttestationError
from lebrel_encrypted.client import PRODUCTION_SIGNING_KEY_ID
from lebrel_encrypted.node_attestation import PINNED_NODE_RELEASES, verify_node_attestation

from test_client import BytesStream, PUBLIC_KEY, metadata

DOCUMENT = json.loads((Path(__file__).parent / "fixtures" / "node" / "attestation.json").read_text())
KEY_ID = DOCUMENT["encryption_key_id"]


@pytest.fixture(autouse=True)
def intel_chain(monkeypatch):
    # Intel's chain needs Intel's servers; every other step is checked on the recorded bytes.
    monkeypatch.setattr(node_attestation, "_chain", lambda quote: (True, "signature chain ok, TCB UpToDate"))


def verify(document=DOCUMENT, **changes):
    arguments = {"signing_key_id": PRODUCTION_SIGNING_KEY_ID, "encryption_key_id": KEY_ID}
    arguments.update(changes)
    return verify_node_attestation(document, **arguments)


def test_the_recorded_document_of_the_node_verifies_for_the_key_it_binds():
    attested = verify()
    assert [check.id for check in attested.checks] == ["binding", "log", "system", "app", "compose", "mr_config_id", "pinned_release", "release_pinned", "cards", "intel_chain"]
    assert all(check.ok for check in attested.checks) and attested.chain_checked
    assert attested.encryption_key_id == KEY_ID and attested.release in PINNED_NODE_RELEASES and attested.release != attested.pinned_release


@pytest.mark.parametrize("changes, refused", [
    ({"encryption_key_id": "0" * 64}, "binding"),
    ({"signing_key_id": "1" * 64}, "binding"),
    ({"nonce": b"\x01"}, "binding"),
    ({"composes": ("2" * 64,)}, "compose"),
    ({"apps": ("3" * 40,)}, "app"),
    ({"systems": ()}, "system"),
    ({"allowed_releases": ()}, "release_pinned"),
])
def test_a_quote_for_another_key_system_compose_or_release_is_refused(changes, refused):
    with pytest.raises(AttestationError, match=f"^{refused}:"):
        verify(**changes)


def test_a_release_taken_while_running_is_only_left_unchecked_when_the_caller_says_so():
    attested = verify(allowed_releases=None)
    unchecked = [check for check in attested.checks if check.id == "release_pinned"]
    assert len(unchecked) == 1 and not unchecked[0].ok and unchecked[0].detail.startswith("not checked")


def test_a_document_that_was_touched_is_refused():
    for change in (
        lambda d: d.__setitem__("release_sha256", "4" * 64),
        lambda d: d.__setitem__("pinned_release_sha256", "5" * 64),
        lambda d: d["event_log"].pop(),
        lambda d: d["event_log"][-1].__setitem__("event_payload", "00"),
        # a byte of the measured system (mr_td), inside the report the processor signed
        lambda d: d.__setitem__("quote", d["quote"][:368] + ("0" if d["quote"][368] != "0" else "1") + d["quote"][369:]),
        lambda d: d.__setitem__("scheme", "lebrel-node-attestation-v0"),
        lambda d: d["info"].__setitem__("tcb_info", "{}"),
    ):
        touched = copy.deepcopy(DOCUMENT)
        if isinstance(touched["event_log"], str):
            touched["event_log"] = json.loads(touched["event_log"])
        change(touched)
        with pytest.raises(AttestationError):
            verify(touched)
    assert verify(copy.deepcopy(DOCUMENT)).chain_checked


def test_without_intels_chain_the_node_is_refused_unless_the_caller_allows_it(monkeypatch):
    monkeypatch.setattr(node_attestation, "_chain", lambda quote: (None, "dcap-qvl is not installed"))
    with pytest.raises(AttestationError, match="Intel's chain was not checked"):
        verify()
    assert verify(allow_unverified_chain=True).chain_checked is False
    monkeypatch.setattr(node_attestation, "_chain", lambda quote: (False, "TCB status Revoked"))
    with pytest.raises(AttestationError, match="^intel_chain:"):
        verify(allow_unverified_chain=True)


# The client: nothing of the conversation leaves before the machine has attested to the key.

def client(handler, verifier, clock=lambda: 1010, **options):
    return Lebrel("leb_live_test", _transport=httpx.MockTransport(handler), _clock=clock, _sleep=lambda seconds: None,
                  signing_public_key=base64.b64encode(PUBLIC_KEY).decode(), attest_node=True, _verify_node_attestation=verifier, **options)


def served(seen, attestation_key=None, attestation_status=200):
    key = attestation_key or json.loads(base64.b64decode(json.loads(metadata())["payload"]))["keyId"]

    def handler(request):
        seen.append(request)
        if request.url.path == "/.well-known/lebrel-encryption":
            return httpx.Response(200, stream=BytesStream(metadata()))
        if request.url.path == "/.well-known/attestation":
            return httpx.Response(attestation_status, stream=BytesStream(json.dumps({"scheme": "lebrel-node-attestation-v1", "encryption_key_id": key}).encode()))
        return httpx.Response(503, stream=BytesStream(b"{}"))
    return handler


def test_the_node_is_asked_for_its_attestation_before_anything_is_encrypted_and_a_refusal_sends_nothing():
    seen = []

    def refuse(document, **arguments):
        raise AttestationError("compose: measured compose is not one this client knows")
    with client(served(seen), refuse) as lebrel:
        with pytest.raises(EncryptionError, match="attestation was refused: compose"):
            lebrel.create(messages=[{"role": "user", "content": "secret-user-text"}])
    assert [request.url.path for request in seen] == ["/.well-known/lebrel-encryption", "/.well-known/attestation"]
    assert all(b"secret-user-text" not in request.content and "authorization" not in request.headers for request in seen)


def test_an_unavailable_attestation_sends_nothing():
    seen = []
    with client(served(seen, attestation_status=503), lambda document, **arguments: None) as lebrel:
        with pytest.raises(EncryptionError, match="attestation is unavailable"):
            lebrel.create(messages=[{"role": "user", "content": "secret-user-text"}])
    assert [request.url.path for request in seen] == ["/.well-known/lebrel-encryption", "/.well-known/attestation"]


def test_the_verifier_is_given_the_pinned_signing_key_and_the_key_about_to_be_used_and_its_word_is_kept_five_minutes():
    seen, asked, now = [], [], [1010]

    def accept(document, **arguments):
        asked.append(arguments)
        return object()
    with client(served(seen), accept, clock=lambda: now[0]) as lebrel:
        for _ in range(2):
            with pytest.raises(Exception):
                lebrel.create(messages=[{"role": "user", "content": "hello"}])
        now[0] += 301 - 300 + 250  # still inside the configuration's five minutes and the attestation's
        with pytest.raises(Exception):
            lebrel.create(messages=[{"role": "user", "content": "hello"}])
    paths = [request.url.path for request in seen]
    assert paths.count("/.well-known/attestation") == 1 and paths.count("/v1/chat/completions") == 3
    key = json.loads(base64.b64decode(json.loads(metadata())["payload"]))["keyId"]
    assert asked == [{"signing_key_id": hashlib.sha256(PUBLIC_KEY).hexdigest(), "encryption_key_id": key, "allow_unverified_chain": False, "allowed_releases": PINNED_NODE_RELEASES}]


def test_an_attestation_for_another_key_is_asked_again_and_then_refused_without_sending_anything():
    seen = []
    with client(served(seen, attestation_key="f" * 64), lambda document, **arguments: object()) as lebrel:
        with pytest.raises(EncryptionError, match="names another key"):
            lebrel.create(messages=[{"role": "user", "content": "secret-user-text"}])
    paths = [request.url.path for request in seen]
    assert paths.count("/.well-known/attestation") == 4 and "/v1/chat/completions" not in paths


def test_against_lebrels_production_key_the_node_is_attested_by_default_and_a_test_anchor_is_not():
    assert Lebrel("leb_live_test")._attest_node is True
    assert Lebrel("leb_live_test", signing_public_key=base64.b64encode(PUBLIC_KEY).decode())._attest_node is False
    assert Lebrel("leb_live_test", attest_node=False)._attest_node is False
