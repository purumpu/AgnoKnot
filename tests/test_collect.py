"""Reading current configurations through Nornir with the credentials held in memory."""

from pathlib import Path

import paramiko
import pytest

from agnoknot.deploy.collect import RUNNING, fetch
from agnoknot.deploy.inventory import nornir
from agnoknot.model import load_model
from doubles import SpyConnections, make_credentials

ROOT = Path(__file__).parent.parent


@pytest.fixture(scope="module")
def model():
    return load_model(ROOT / "inventory")


@pytest.fixture(scope="module")
def creds():
    return make_credentials()


def test_inventory_has_one_host_per_device(model):
    nr = nornir(model, ["core1", "br1"], workers=4)
    assert set(nr.inventory.hosts) == {"core1", "br1"}
    assert nr.inventory.hosts["br1"].hostname == "10.255.0.32"
    assert nr.inventory.hosts["br1"].platform == "routeros"
    assert nr.runner.num_workers == 4


def test_device_without_management_is_rejected():
    from agnoknot.model import parse_model
    from helpers import model_data, router

    m = parse_model(model_data([router("r1", {"eth1": "10.0.0.1/30"})], []))
    with pytest.raises(ValueError, match="no management address"):
        nornir(m, ["r1"], 1)


def test_running_configuration_of_each_platform(model, creds):
    spy = SpyConnections({c: f"output of {c}" for c in RUNNING.values()})
    results = fetch(model, ["core1", "dist1", "srv1"], creds, connect_handler=spy)
    assert [(r.device, r.ok, r.text) for r in results] == [
        ("core1", True, "output of show running-config"),
        ("dist1", True, "output of /export terse"),
        ("srv1", True, "output of vtysh -c 'show running-config'"),
    ]
    for params in spy.opened:
        assert params["username"] == "netops" and params["session_log"] is None
        assert isinstance(params["pkey"], paramiko.PKey) and "key_file" not in params and "password" not in params


@pytest.mark.parametrize("device", ["core1", "dist1", "srv1"])
def test_netmiko_session_uses_the_key_from_memory(model, creds, device):
    """Real Netmiko, not connected: paramiko gets the key object, no key file, no key search, no agent."""
    from netmiko import ConnectHandler

    from agnoknot.deploy.collect import connect

    session = connect(model.devices[device], creds, lambda **p: ConnectHandler(**p, auto_connect=False))
    params = session._connect_params_dict()
    assert params["pkey"].get_base64() == creds.public_key.split()[1]
    assert params["key_filename"] is None and params["look_for_keys"] is False and params["allow_agent"] is False
    assert params["password"] in (None, "") and params["username"] == "netops"


def test_one_failed_device_does_not_stop_the_others(model, creds):
    spy = SpyConnections({"show running-config": "hostname core1", "/export terse": ""},
                         down={"10.255.0.12"})
    results = {r.device: r for r in fetch(model, ["core1", "core2", "br1"], creds, connect_handler=spy)}
    assert results["core1"].ok
    assert results["core2"].error == "TimeoutError: connection to 10.255.0.12 timed out"
    assert results["br1"].error == "empty output"


def test_error_text_never_carries_a_secret(model, creds):
    class Leaky(SpyConnections):
        def __call__(self, **params):
            raise RuntimeError(f"bad password {creds.password}")

    [result] = fetch(model, ["core1"], creds, connect_handler=Leaky({}))
    assert creds.password not in result.error and "<hidden>" in result.error


def test_given_command_replaces_the_running_configuration(model, creds):
    spy = SpyConnections({"show file systems": "unix: flash:"})
    [result] = fetch(model, ["sw1"], creds, command="show file systems", connect_handler=spy)
    assert result.text == "unix: flash:" and spy.sent == [("10.255.0.21", "show file systems")]
    [empty] = fetch(model, ["br1"], creds, command="/system scheduler print terse", connect_handler=spy)
    assert empty.ok and empty.text == ""
