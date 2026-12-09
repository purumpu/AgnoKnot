"""Reading current configurations through Nornir with the credentials held in memory."""

from pathlib import Path

import paramiko
import pytest

from agnoknot.deploy.collect import RUNNING, IncompleteOutput, fetch, read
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
    outputs = {c: f"output of {c}" for c in RUNNING.values()}
    outputs["/export terse"] = "/system identity set name=dist1"
    spy = SpyConnections(outputs)
    results = fetch(model, ["core1", "dist1", "srv1"], creds, connect_handler=spy)
    assert [(r.device, r.ok, r.text) for r in results] == [
        ("core1", True, "output of show running-config"),
        ("dist1", True, "/system identity set name=dist1"),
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


@pytest.mark.parametrize("command, output, error", [
    ("/export terse", "/system identity set name=br1\n/system keymat-provider\n[netops@br1] >",
     "IncompleteOutput: '/export terse': the prompt of the device is inside the output"),
    ("/export terse", "/system identity set name=br1\n/system keymat-provider",
     "IncompleteOutput: '/export terse': line cut short: '/system keymat-provider'"),
    ("/export terse", "/system identity set name=br1\n/snmp community authentication-password=x1",
     "IncompleteOutput: '/export terse': line cut short: '/snmp community authentication-password=<masked>'"),
    ("/system scheduler print terse", "[netops@br1] /system scheduler>",
     "IncompleteOutput: '/system scheduler print terse': the prompt of the device is inside the output"),
])
def test_routeros_output_with_the_prompt_or_cut_short_is_a_read_error(model, creds, command, output, error):
    """Such output never becomes a configuration: the device gets a read error instead."""
    spy = SpyConnections({command: output})
    [result] = fetch(model, ["br1"], creds, command=None if command == "/export terse" else command,
                     connect_handler=spy)
    assert result.error == error and result.text == ""


def test_routeros_read_error_is_read_once_more():
    """Output with the prompt inside is read again in the same session; the second failure is the error."""
    whole = "/system identity set name=br1\n"
    outputs = ["/system identity set name=br1\n[netops@br1] >", whole]
    conn = type("Conn", (), {"send_command": lambda self, c, read_timeout=None: outputs.pop(0)})()
    assert read(conn, "routeros", "/export terse") == whole and outputs == []
    outputs = ["[netops@br1] >", "/system keymat-provider", whole]
    with pytest.raises(IncompleteOutput, match="line cut short"):
        read(conn, "routeros", "/export terse")
    assert outputs == [whole]


def test_whole_routeros_export_is_read():
    text = "# 2026-12-06 by RouterOS 7.24.5\n/interface ethernet set [ find default-name=ether2 ] comment=wan1\n"
    conn = type("Conn", (), {"send_command": lambda self, c, read_timeout=None: text})()
    assert read(conn, "routeros", "/system note export verbose terse") == text
    assert read(conn, "ios", "show running-config") == text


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
