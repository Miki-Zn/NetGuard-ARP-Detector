"""Tests must never access a live capture device."""

from importlib.util import find_spec

import pytest


@pytest.fixture(autouse=True)
def block_capture(monkeypatch: pytest.MonkeyPatch) -> None:
    if find_spec("scapy") is None:
        # Pure event tests do not depend on the packet parser.
        return
    from scapy.config import conf

    def denied(**_kwargs: object) -> None:
        pytest.fail("A test requested real capture")

    monkeypatch.setattr(conf, "L2listen", denied)
