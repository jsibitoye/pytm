"""Check whether DR01 ties sensitivity and missing protection to the same data."""

import json
from pathlib import Path

import pytest

from pytm import TM, Classification, Data, Dataflow, Datastore, Server, Threat


@pytest.fixture(autouse=True)
def reset_model():
    TM.reset()
    yield
    TM.reset()


@pytest.fixture
def threat():
    path = Path(__file__).resolve().parents[1] / "pytm/threatlib/threats.json"
    return Threat(
        **next(item for item in json.loads(path.read_bytes()) if item["SID"] == "DR01")
    )


def make_flow(data, is_response, transit_encrypted=True):
    model = TM("Mixed-data DR01 check")
    service = Server("Service", maxClassification=Classification.RESTRICTED)
    store = Datastore("Store", maxClassification=Classification.RESTRICTED)
    source, sink = (store, service) if is_response else (service, store)
    flow = Dataflow(
        source,
        sink,
        "Request or response",
        data=data,
        isResponse=is_response,
        maxClassification=Classification.RESTRICTED,
    )
    flow.controls.isEncrypted = transit_encrypted
    assert model.check()
    assert not flow.hasDataLeaks()
    return flow


def sensitive_data(flag, stored, encrypted):
    return Data(
        "Sensitive item",
        classification=Classification.RESTRICTED,
        **{flag: True},
        isStored=stored,
        isSourceEncryptedAtRest=encrypted,
        isDestEncryptedAtRest=encrypted,
    )


def public_data():
    return Data(
        "Public item",
        classification=Classification.PUBLIC,
        isPII=False,
        isCredentials=False,
        isStored=True,
        isSourceEncryptedAtRest=False,
        isDestEncryptedAtRest=False,
    )


@pytest.mark.parametrize("is_response", [False, True], ids=["request", "response"])
@pytest.mark.parametrize("flag", ["isPII", "isCredentials"])
def test_transient_sensitive_data_with_public_stored_data(threat, is_response, flag):
    flow = make_flow(
        [sensitive_data(flag, stored=False, encrypted=False), public_data()],
        is_response,
    )
    assert not threat.apply(flow)


@pytest.mark.parametrize("is_response", [False, True], ids=["request", "response"])
@pytest.mark.parametrize("flag", ["isPII", "isCredentials"])
def test_encrypted_sensitive_data_with_public_stored_data(threat, is_response, flag):
    flow = make_flow(
        [sensitive_data(flag, stored=True, encrypted=True), public_data()],
        is_response,
    )
    assert not threat.apply(flow)


@pytest.mark.parametrize("is_response", [False, True], ids=["request", "response"])
@pytest.mark.parametrize("flag", ["isPII", "isCredentials"])
def test_unprotected_sensitive_data_is_reported(threat, is_response, flag):
    flow = make_flow(
        [sensitive_data(flag, stored=True, encrypted=False), public_data()],
        is_response,
    )
    assert threat.apply(flow)


@pytest.mark.parametrize("is_response", [False, True], ids=["request", "response"])
def test_public_stored_data_alone_is_not_reported(threat, is_response):
    assert not threat.apply(make_flow([public_data()], is_response))


@pytest.mark.parametrize("is_response", [False, True], ids=["request", "response"])
@pytest.mark.parametrize("flag", ["isPII", "isCredentials"])
def test_transient_sensitive_data_alone_is_not_reported(threat, is_response, flag):
    flow = make_flow([sensitive_data(flag, stored=False, encrypted=False)], is_response)
    assert not threat.apply(flow)


@pytest.mark.parametrize("is_response", [False, True], ids=["request", "response"])
@pytest.mark.parametrize("flag", ["isPII", "isCredentials"])
def test_unencrypted_transit_is_reported(threat, is_response, flag):
    flow = make_flow(
        [sensitive_data(flag, stored=False, encrypted=False)],
        is_response,
        transit_encrypted=False,
    )
    assert threat.apply(flow)
