"""Tests must never access a live capture device."""

import pytest
from scapy.config import conf


@pytest.fixture(autouse=True)
def block_capture(monkeypatch: pytest.MonkeyPatch) -> None:
    def denied(**_kwargs: object) -> None:
        pytest.fail("A test requested real capture")

    monkeypatch.setattr(conf, "L2listen", denied)
