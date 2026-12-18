# Copyright 2025 Canonical Ltd.
# See LICENSE file for licensing details.

"""Harness fixtures for the legacy unit tests.

New unit tests use Scenario (``ops.testing.Context``) instead of Harness.
"""

from typing import Iterator
from unittest.mock import MagicMock

import pytest
from ops.testing import Harness

from charm import ContentCacheCharm


@pytest.fixture(name="harness", scope="function")
def harness_fixture(monkeypatch, mock_nginx_manager: MagicMock) -> Iterator[Harness]:
    """The ops testing harness fixture.

    The mock_nginx_manager is to ensure the nginx_manager module is patched.
    """
    harness = Harness(ContentCacheCharm)
    harness.add_network("10.0.0.1", endpoint="certificates")
    harness.set_leader(True)
    harness.begin_with_initial_hooks()
    yield harness
    harness.cleanup()


@pytest.fixture(name="charm", scope="function")
def charm_fixture(harness: Harness) -> ContentCacheCharm:
    """The charm fixture."""
    return harness.charm


@pytest.fixture(name="follower_harness", scope="function")
def follower_harness_fixture(monkeypatch, mock_nginx_manager: MagicMock) -> Iterator[Harness]:
    """A non-leader harness for follower-side behavior."""
    harness = Harness(ContentCacheCharm)
    harness.add_network("10.0.0.1", endpoint="certificates")
    harness.set_leader(False)
    harness.begin_with_initial_hooks()
    yield harness
    harness.cleanup()
