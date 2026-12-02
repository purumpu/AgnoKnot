"""Helpers for editing raw model dictionaries in tests."""


def device(data: dict, name: str) -> dict:
    return next(d for d in data["devices"] if d["name"] == name)


def interface(data: dict, dev: str, name: str) -> dict:
    return next(i for i in device(data, dev)["interfaces"] if i["name"] == name)
