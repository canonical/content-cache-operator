# Copyright 2026 Canonical Ltd.
# See LICENSE file for licensing details.

"""Integration test for ingress-configurator compatibility.

The pinned ingress-configurator revision vendors the pre-shared-library cache-config
module. This test checks that it interoperates with this repository's content-cache in
both directions:

* ingress-configurator reads and validates the ``cache-backend`` published by
  content-cache.
* content-cache reads and validates the cache configuration published by
  ingress-configurator.

No real haproxy or origin backend is needed: ``any-charm`` provides the haproxy-route
endpoint ingress-configurator publishes its requirements to, and the backend address is
never contacted because only relation data is checked.
"""

import json
import platform
from urllib.parse import urlparse

import pytest
import pytest_asyncio
from juju.application import Application
from juju.model import Model
from juju.unit import Unit

from tests.integration.helpers import (
    CACHE_APP_NAME,
    CACHE_INACTIVE,
    CACHE_MAX_SIZE,
    run_in_unit,
)

INGRESS_APP_NAME = "ingress"
MOCK_HAPROXY_APP_NAME = "haproxy"

HAPROXY_ROUTE_MOCK_CHARM_NAME = "any-charm"
HAPROXY_ROUTE_MOCK_CHANNEL = "latest/beta"
INGRESS_CHARM_NAME = "ingress-configurator"
INGRESS_CHANNEL = "latest/edge"
# ingress-configurator revisions still using the vendored cache-config module. Revision
# numbers are per architecture.
INGRESS_REVISIONS = {"x86_64": 162, "aarch64": 163}

BACKEND_ADDRESS = "10.0.0.1"
BACKEND_PORT = 80

CACHE_FAIL_TIMEOUT = "1m"
CACHE_PROXY_CACHE_VALID = "200 1h"
HEALTHCHECK_INTERVAL_SECONDS = 30
HEALTHCHECK_PATH = "/healthz"
HEALTHCHECK_SSL_VERIFY = False


async def _relation_app_data(unit: Unit, endpoint: str, remote_app: str) -> dict[str, str]:
    """Read the application databag a remote app publishes over a relation.

    Args:
        unit: The unit to run ``relation-get`` on.
        endpoint: The relation endpoint name on that unit.
        remote_app: The remote application name owning the databag.

    Returns:
        The decoded application databag.
    """
    return_code, stdout, stderr = await run_in_unit(
        unit=unit,
        command=(f"relation-get --format=json --app -r $(relation-ids {endpoint}) - {remote_app}"),
    )
    assert return_code == 0, f"Failed to read {endpoint} application data: {stderr}"
    data = json.loads(stdout or "{}")
    assert isinstance(data, dict), f"Unexpected {endpoint} application data: {stdout}"
    return data


async def _relation_unit_data(unit: Unit, endpoint: str, remote_unit: str) -> dict[str, str]:
    """Read a remote unit's databag over a relation.

    Args:
        unit: The unit to run ``relation-get`` on.
        endpoint: The relation endpoint name on that unit.
        remote_unit: The remote unit name owning the databag.

    Returns:
        The decoded unit databag.
    """
    return_code, stdout, stderr = await run_in_unit(
        unit=unit,
        command=f"relation-get --format=json -r $(relation-ids {endpoint}) - {remote_unit}",
    )
    assert return_code == 0, f"Failed to read {endpoint} unit data: {stderr}"
    data = json.loads(stdout or "{}")
    assert isinstance(data, dict), f"Unexpected {endpoint} unit data: {stdout}"
    return data


@pytest_asyncio.fixture(name="cache_app", scope="module")
async def cache_app_fixture(model: Model, charm_file: str) -> Application:
    """Deploy the content-cache charm built from this repository."""
    return await model.deploy(charm_file, CACHE_APP_NAME, base="ubuntu@24.04")


@pytest_asyncio.fixture(name="ingress_app", scope="module")
async def ingress_app_fixture(model: Model) -> Application:
    """Deploy the pinned ingress-configurator revision."""
    if (revision := INGRESS_REVISIONS.get(platform.machine())) is None:
        pytest.skip(f"No pinned ingress-configurator revision for {platform.machine()}.")
    return await model.deploy(
        INGRESS_CHARM_NAME,
        INGRESS_APP_NAME,
        channel=INGRESS_CHANNEL,
        revision=revision,
        base="ubuntu@24.04",
        config={
            "backend-addresses": BACKEND_ADDRESS,
            "backend-ports": str(BACKEND_PORT),
            "cache-fail-timeout": CACHE_FAIL_TIMEOUT,
            "cache-inactive": CACHE_INACTIVE,
            "cache-max-size": CACHE_MAX_SIZE,
            "cache-proxy-cache-valid": CACHE_PROXY_CACHE_VALID,
            "health-check-interval": HEALTHCHECK_INTERVAL_SECONDS,
            "health-check-rise": 2,
            "health-check-fall": 3,
            "health-check-path": HEALTHCHECK_PATH,
            "cache-healthcheck-ssl-verify": HEALTHCHECK_SSL_VERIFY,
        },
    )


@pytest_asyncio.fixture(name="mock_haproxy_app", scope="module")
async def mock_haproxy_app_fixture(model: Model) -> Application:
    """Deploy a mock haproxy-route provider."""
    return await model.deploy(
        HAPROXY_ROUTE_MOCK_CHARM_NAME,
        MOCK_HAPROXY_APP_NAME,
        channel=HAPROXY_ROUTE_MOCK_CHANNEL,
        base="ubuntu@24.04",
    )


@pytest.mark.abort_on_fail
@pytest.mark.asyncio
async def test_ingress_configurator_integrates_with_content_cache(
    model: Model,
    cache_app: Application,
    ingress_app: Application,
    mock_haproxy_app: Application,
) -> None:
    """
    arrange: The content-cache, ingress-configurator, and mock haproxy-route
        applications deployed.
    act: Integrate content-cache with ingress-configurator, and ingress-configurator
        with the mock haproxy-route provider.
    assert:
        1. Both content-cache and ingress-configurator become active, which requires each
           side to parse the other's cache-config data.
        2. ingress-configurator publishes the cache configuration content-cache can read.
        3. ingress-configurator forwards the cache backend published by content-cache to
           haproxy-route.
    """
    await model.integrate(f"{CACHE_APP_NAME}:cache-config", f"{INGRESS_APP_NAME}:cache-config")
    await model.integrate(
        f"{INGRESS_APP_NAME}:haproxy-route",
        f"{MOCK_HAPROXY_APP_NAME}:provide-haproxy-route",
    )
    # 1.
    await model.wait_for_idle(
        [cache_app.name, ingress_app.name],
        status="active",
        timeout=30 * 60,
    )
    assert ingress_app.units[0].workload_status_message == "Ready"

    # 2.
    ingress_data = await _relation_app_data(cache_app.units[0], "cache-config", INGRESS_APP_NAME)
    assert json.loads(ingress_data["backends"]) == [f"http://{BACKEND_ADDRESS}:{BACKEND_PORT}"]
    assert ingress_data["fail_timeout"] == CACHE_FAIL_TIMEOUT
    assert json.loads(ingress_data["healthcheck_interval"]) == HEALTHCHECK_INTERVAL_SECONDS * 1000
    assert ingress_data["healthcheck_path"] == HEALTHCHECK_PATH
    assert json.loads(ingress_data["healthcheck_ssl_verify"]) is HEALTHCHECK_SSL_VERIFY
    assert json.loads(ingress_data["healthcheck_valid_status"]) == [200]
    assert json.loads(ingress_data["proxy_cache_valid"]) == [CACHE_PROXY_CACHE_VALID]
    assert ingress_data["cache_inactive"] == CACHE_INACTIVE
    assert ingress_data["cache_max_size"] == CACHE_MAX_SIZE

    # 3.
    cache_backend_data = await _relation_unit_data(
        ingress_app.units[0], "cache-config", cache_app.units[0].name
    )
    cache_backend = urlparse(str(cache_backend_data["cache-backend"]))
    haproxy_data = await _relation_app_data(
        mock_haproxy_app.units[0], "provide-haproxy-route", INGRESS_APP_NAME
    )
    assert json.loads(haproxy_data["hosts"]) == [cache_backend.hostname]
    assert json.loads(haproxy_data["ports"]) == [cache_backend.port]
    # haproxy-route omits fields equal to their defaults, so protocol is absent for http.
    assert json.loads(haproxy_data.get("protocol", '"http"')) == cache_backend.scheme
