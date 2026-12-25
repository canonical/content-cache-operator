# Copyright 2025 Canonical Ltd.
# See LICENSE file for licensing details.

"""Test the charm state."""

import ipaddress
from unittest.mock import MagicMock

import ops
import pydantic
import pytest
from cryptography.fernet import Fernet
from ops import testing

from cache_config.v0.cache_config import (
    CacheConfigProvider,
    CacheConfigRequirerAppData,
    CacheConfigRequirersData,
    encrypt_s3_credentials,
)
from errors import ConfigurationError, IntegrationDataError
from state import (
    DEFAULT_S3_REGION,
    LocationConfig,
    S3Config,
    _to_location_config,
    get_cache_backend_url,
    get_client_ip_hash_salt,
    get_nginx_config,
    is_client_ip_hash_salt_secret,
)
from tests.unit.conftest import SAMPLE_INTEGRATION_DATA

# Field-level validation is covered by test_cache_config_lib.py. The tests here cover this
# charm's responsibilities: reshaping validated data and wiring get_nginx_config to the provider.

SAMPLE_APP_DATA = CacheConfigRequirerAppData(
    backends=["http://10.10.1.1:80", "http://10.10.2.2:80"],
    fail_timeout="30s",
    healthcheck_interval=2000,
    healthcheck_path="/",
    healthcheck_valid_status=[200],
    healthcheck_ssl_verify=False,
    proxy_cache_valid=["200 302 1h", "404 1m"],
)


def test_to_location_config_reshapes_requirer_data():
    """
    arrange: Validated cache-config requirer app data.
    act: Convert to LocationConfig.
    assert: The nginx-rendering shape has the equivalent, correctly-typed fields.
    """
    config = _to_location_config(SAMPLE_APP_DATA)

    assert isinstance(config, LocationConfig)
    assert len(config.backends) == 2
    assert config.backends[0].host == "10.10.1.1"
    assert config.backends[0].scheme == "http"
    assert config.backends[1].host == "10.10.2.2"
    assert config.fail_timeout == "30s"
    assert config.proxy_cache_valid == ("200 302 1h", "404 1m")
    assert config.healthcheck_config.ssl_verify is False
    assert config.healthcheck_config.path == "/"
    assert config.healthcheck_config.interval == 2000
    assert config.backend_hostname == ""
    assert config.cache_inactive == "10m"
    assert config.cache_max_size == ""


def test_get_nginx_config_returns_per_relation_dict():
    """
    arrange: A fake CacheConfigProvider returning data for one relation.
    act: Call get_nginx_config.
    assert: Returns a dict keyed by relation id with the reshaped LocationConfig.
    """
    provider = MagicMock()
    provider.get_requirers_data.return_value = CacheConfigRequirersData(
        requirers={7: SAMPLE_APP_DATA},
        invalid_relation_ids=set(),
    )

    result = get_nginx_config(provider)

    assert set(result.configs) == {7}
    assert isinstance(result.configs[7], LocationConfig)
    assert result.configs[7].backends[0].host == "10.10.1.1"
    assert result.invalid_relation_ids == set()


def test_get_nginx_config_empty_when_no_requirers():
    """
    arrange: A fake CacheConfigProvider with no requirer data.
    act: Call get_nginx_config.
    assert: Returns an empty dict.
    """
    provider = MagicMock()
    provider.get_requirers_data.return_value = CacheConfigRequirersData(
        requirers={},
        invalid_relation_ids=set(),
    )

    result = get_nginx_config(provider)

    assert result.configs == {}
    assert result.invalid_relation_ids == set()


def test_get_nginx_config_skips_invalid_relations():
    """
    arrange: A fake CacheConfigProvider with one valid and one invalid relation.
    act: Call get_nginx_config.
    assert: The valid relation is returned and the invalid relation's backend is cleared.
    """
    provider = MagicMock()
    provider.get_requirers_data.return_value = CacheConfigRequirersData(
        requirers={7: SAMPLE_APP_DATA},
        invalid_relation_ids={8},
    )

    result = get_nginx_config(provider)

    assert set(result.configs) == {7}
    assert result.invalid_relation_ids == {8}
    provider.clear_cache_backend.assert_called_once_with(8)


def test_get_nginx_config_raises_when_all_requirers_invalid():
    """
    arrange: A fake CacheConfigProvider whose only relation has invalid data.
    act: Call get_nginx_config.
    assert: The charm's own IntegrationDataError is raised instead, so callers only need to
        catch content-cache's error types.
    """
    provider = MagicMock()
    provider.get_requirers_data.return_value = CacheConfigRequirersData(
        requirers={},
        invalid_relation_ids={8},
    )

    with pytest.raises(IntegrationDataError, match="8"):
        get_nginx_config(provider)


def test_get_cache_backend_url_uses_https_when_has_cache_cert():
    """
    arrange: A mock charm with a bind address and has_cache_cert=True.
    act: Call get_cache_backend_url.
    assert: Returns an https:// URL.
    """
    charm = MagicMock()
    charm.model.get_binding.return_value.network.bind_address = "10.0.0.1"
    relation = MagicMock()

    result = get_cache_backend_url(charm, relation, 30000, has_cache_cert=True)

    assert result == "https://10.0.0.1:30000"


def test_get_cache_backend_url_http():
    """
    arrange: A mock charm with a bind address and a relation.
    act: Call get_cache_backend_url with port 8080.
    assert: Returns an http URL containing the bind IP and port.
    """
    charm = MagicMock()
    rel = MagicMock()
    charm.model.get_binding.return_value.network.bind_address = "10.1.2.3"
    port = 8080

    result = get_cache_backend_url(charm, rel, port)

    assert result == "http://10.1.2.3:8080"
    charm.model.get_binding.assert_called_once_with(rel)


@pytest.mark.parametrize(
    "bind_address",
    [
        pytest.param(ipaddress.IPv6Address("2001:db8::1"), id="ipv6-address"),
        pytest.param("2001:db8::1", id="ipv6-string"),
    ],
)
def test_get_cache_backend_url_brackets_ipv6(bind_address):
    """
    arrange: A mock charm with an IPv6 bind address.
    act: Call get_cache_backend_url.
    assert: Returns a URL with the IPv6 address in brackets.
    """
    charm = MagicMock()
    charm.model.get_binding.return_value.network.bind_address = bind_address
    relation = MagicMock()

    result = get_cache_backend_url(charm, relation, 30000)

    assert result == "http://[2001:db8::1]:30000"


@pytest.mark.parametrize(
    "bind_address",
    [
        pytest.param(None, id="none"),
        pytest.param("not-an-address", id="hostname"),
        pytest.param("", id="empty"),
    ],
)
def test_get_cache_backend_url_returns_none_for_unusable_address(bind_address):
    """
    arrange: A mock charm with no usable IP binding address.
    act: Call get_cache_backend_url.
    assert: Returns None instead of raising.
    """
    charm = MagicMock()
    charm.model.get_binding.return_value.network.bind_address = bind_address
    relation = MagicMock()

    assert get_cache_backend_url(charm, relation, 30000) is None


def _charm_with_config(config: dict) -> MagicMock:
    """Build a mock charm exposing the given .config dict."""
    charm = MagicMock()
    charm.config = config
    return charm


def test_get_client_ip_hash_salt_returns_none_when_not_configured():
    """
    arrange: A mock charm with no client-ip-hash-salt config.
    act: Call get_client_ip_hash_salt.
    assert: Returns None.
    """
    charm = _charm_with_config({})

    assert get_client_ip_hash_salt(charm) is None


def test_get_client_ip_hash_salt_rejects_blank_secret_uri():
    """
    arrange: A mock charm whose client-ip-hash-salt config is set to a whitespace-only
        value, rather than being genuinely unset (None).
    act: Call get_client_ip_hash_salt.
    assert: ConfigurationError is raised instead of silently disabling hashing.
    """
    charm = _charm_with_config({"client-ip-hash-salt": "   "})

    with pytest.raises(ConfigurationError, match="must reference a valid secret URI"):
        get_client_ip_hash_salt(charm)


def test_get_client_ip_hash_salt_returns_salt_when_valid():
    """
    arrange: A mock charm with a client-ip-hash-salt config pointing at a valid secret.
    act: Call get_client_ip_hash_salt.
    assert: Returns the salt value.
    """
    charm = _charm_with_config({"client-ip-hash-salt": "secret:abc123"})
    charm.model.get_secret.return_value.get_content.return_value = {"salt": "s3cr3t-salt"}

    assert get_client_ip_hash_salt(charm) == "s3cr3t-salt"
    charm.model.get_secret.assert_called_once_with(id="secret:abc123")


def test_get_client_ip_hash_salt_rejects_inaccessible_secret():
    """
    arrange: A mock charm whose secret is not accessible.
    act: Call get_client_ip_hash_salt.
    assert: ConfigurationError is raised.
    """
    import ops

    charm = _charm_with_config({"client-ip-hash-salt": "secret:missing"})
    charm.model.get_secret.side_effect = ops.SecretNotFoundError()

    with pytest.raises(ConfigurationError, match="does not exist or cannot be accessed"):
        get_client_ip_hash_salt(charm)


@pytest.mark.parametrize(
    "secret_content",
    [
        pytest.param({"other": "value"}, id="missing_key"),
        pytest.param({"salt": ""}, id="empty"),
        pytest.param({"salt": "   "}, id="whitespace"),
    ],
)
def test_get_client_ip_hash_salt_rejects_blank_value(secret_content: dict):
    """
    arrange: A mock charm whose secret has no usable 'salt' value.
    act: Call get_client_ip_hash_salt.
    assert: ConfigurationError is raised.
    """
    charm = _charm_with_config({"client-ip-hash-salt": "secret:abc123"})
    charm.model.get_secret.return_value.get_content.return_value = secret_content

    with pytest.raises(ConfigurationError, match="non-empty 'salt' value"):
        get_client_ip_hash_salt(charm)


@pytest.mark.parametrize(
    "salt",
    [
        pytest.param('unsafe"salt', id="quote"),
        pytest.param("unsafe\\salt", id="backslash"),
        pytest.param("unsafe\nsalt", id="control_character"),
        pytest.param("unsafe$salt", id="dollar_sign"),
    ],
)
def test_get_client_ip_hash_salt_rejects_unsafe_value(salt: str):
    """
    arrange: A mock charm whose secret contains a disallowed character.
    act: Call get_client_ip_hash_salt.
    assert: ConfigurationError is raised.
    """
    charm = _charm_with_config({"client-ip-hash-salt": "secret:abc123"})
    charm.model.get_secret.return_value.get_content.return_value = {"salt": salt}

    with pytest.raises(ConfigurationError, match="must not contain control characters"):
        get_client_ip_hash_salt(charm)


def test_is_client_ip_hash_salt_secret_matches_configured_secret():
    """
    arrange: A mock charm with client-ip-hash-salt configured to a specific secret.
    act: Call is_client_ip_hash_salt_secret with that secret's id.
    assert: Returns True.
    """
    charm = _charm_with_config({"client-ip-hash-salt": "secret:abc123"})
    charm.model.get_secret.return_value.id = "secret:abc123"

    assert is_client_ip_hash_salt_secret(charm, "secret:abc123") is True


def test_is_client_ip_hash_salt_secret_rejects_other_secret():
    """
    arrange: A mock charm with client-ip-hash-salt configured to a specific secret.
    act: Call is_client_ip_hash_salt_secret with a different secret's id.
    assert: Returns False.
    """
    charm = _charm_with_config({"client-ip-hash-salt": "secret:abc123"})
    charm.model.get_secret.return_value.id = "secret:abc123"

    assert is_client_ip_hash_salt_secret(charm, "secret:unrelated") is False


def test_is_client_ip_hash_salt_secret_false_when_not_configured():
    """
    arrange: A mock charm with no client-ip-hash-salt config.
    act: Call is_client_ip_hash_salt_secret with any secret id.
    assert: Returns False, without attempting to resolve a secret.
    """
    charm = _charm_with_config({})

    assert is_client_ip_hash_salt_secret(charm, "secret:abc123") is False
    charm.model.get_secret.assert_not_called()


def test_is_client_ip_hash_salt_secret_false_when_configured_secret_inaccessible():
    """
    arrange: A mock charm whose configured client-ip-hash-salt secret cannot be resolved.
    act: Call is_client_ip_hash_salt_secret.
    assert: Returns False instead of raising.
    """
    import ops

    charm = _charm_with_config({"client-ip-hash-salt": "secret:missing"})
    charm.model.get_secret.side_effect = ops.SecretNotFoundError()

    assert is_client_ip_hash_salt_secret(charm, "secret:missing") is False


PROVIDER_META = {
    "name": "content-cache",
    "provides": {"cache-config": {"interface": "content-cache-config"}},
}
S3_DATA = {
    **SAMPLE_INTEGRATION_DATA,
    "backend_hostname": "radosgw.example.com",
    "s3_bucket": "example-cache-site",
    "s3_endpoint": "http://radosgw.example.com",
}


class _ProviderCharm(ops.CharmBase):
    """Minimal charm using the cache-config provider."""

    def __init__(self, framework: ops.Framework):
        """Initialize the charm.

        Args:
            framework: The ops framework.
        """
        super().__init__(framework)
        self.cache_config = CacheConfigProvider(self)


def _nginx_config_for(relations: list[testing.Relation], secrets: set[testing.Secret]):
    """Run get_nginx_config in a provider charm with the given relations and secrets.

    Args:
        relations: The cache-config relations.
        secrets: The secrets in the model.

    Returns:
        The result of get_nginx_config.
    """
    ctx = testing.Context(_ProviderCharm, meta=PROVIDER_META)
    state = testing.State(leader=True, relations=set(relations), secrets=secrets)
    with ctx(ctx.on.update_status(), state) as manager:
        return get_nginx_config(manager.charm.cache_config)


def _s3_relation(
    relation_id: int, key: str, *, bucket: str = "example-cache-site", **credentials: str
) -> tuple[testing.Relation, testing.Secret]:
    """Build an S3 relation whose requirer encrypted its credentials, and the key secret.

    Args:
        relation_id: The relation id.
        key: The relation's Fernet key.
        bucket: The bucket the credentials were encrypted for.
        credentials: The access_key and secret_key to encrypt.

    Returns:
        The relation and the secret holding its key.
    """
    payload = encrypt_s3_credentials(
        key,
        bucket,
        credentials.get("access_key", "AKID"),
        credentials.get("secret_key", "s3cr3t"),
    )
    relation = testing.Relation(
        "cache-config",
        id=relation_id,
        remote_app_name=f"requirer-{relation_id}",
        remote_app_data={**S3_DATA, "s3_credentials_encrypted": payload},
    )
    secret = testing.Secret(
        tracked_content={"encryption-key": key},
        owner="app",
        label=f"s3-credentials-key-{relation_id}",
    )
    return relation, secret


def test_s3_config_defaults_region():
    """
    arrange: an S3 configuration without a region.
    act: build it.
    assert: the default region is used and the secret key is not in its representation.
    """
    s3 = S3Config(bucket="assets", access_key="AKID", secret_key="s3cr3t")  # type: ignore[arg-type]

    assert s3.region == DEFAULT_S3_REGION
    assert "s3cr3t" not in repr(s3)


@pytest.mark.parametrize(
    "access_key, secret_key",
    [
        pytest.param("AK/ID", "Zx9Qw7", id="slash in access key"),
        pytest.param("AK ID", "Zx9Qw7", id="space in access key"),
        pytest.param("AKID", "Zx9 Qw7", id="space in secret key"),
        pytest.param("AKID", "Zx9Qw7\n", id="newline in secret key"),
        pytest.param("AKID", "", id="empty secret key"),
    ],
)
def test_s3_config_rejects_unusable_keys(access_key: str, secret_key: str):
    """
    arrange: keys with characters that cannot be used in the signature.
    act: build the S3 configuration.
    assert: validation fails.
    """
    with pytest.raises(pydantic.ValidationError):
        S3Config(bucket="assets", access_key=access_key, secret_key=secret_key)  # type: ignore[arg-type]


def test_get_nginx_config_with_s3_credentials():
    """
    arrange: a relation whose requirer sent credentials encrypted with the shared key.
    act: get the nginx configuration.
    assert: the site signs its requests with the decrypted credentials.
    """
    relation, secret = _s3_relation(1, Fernet.generate_key().decode())

    result = _nginx_config_for([relation], {secret})

    s3 = result.configs[relation.id].s3
    assert s3 is not None
    assert (s3.bucket, s3.region, s3.access_key) == ("example-cache-site", "us-east-1", "AKID")
    assert s3.secret_key.get_secret_value() == "s3cr3t"
    assert not result.pending_s3_relation_ids


def test_get_nginx_config_without_s3_keeps_sites_anonymous():
    """
    arrange: a relation without S3 fields.
    act: get the nginx configuration.
    assert: the site is configured without S3 signing.
    """
    relation = testing.Relation("cache-config", id=1, remote_app_data=SAMPLE_INTEGRATION_DATA)

    result = _nginx_config_for([relation], set())

    assert result.configs[relation.id].s3 is None


@pytest.mark.parametrize(
    "send_credentials, share_key",
    [
        pytest.param(False, True, id="credentials not sent yet"),
        pytest.param(True, False, id="key not readable yet"),
    ],
)
def test_get_nginx_config_s3_pending(send_credentials: bool, share_key: bool):
    """
    arrange: a plain site, and an S3 site without credentials or key yet.
    act: get the nginx configuration.
    assert: the S3 site is left out and reported as pending, the plain site is kept.
    """
    s3_relation, secret = _s3_relation(1, Fernet.generate_key().decode())
    if not send_credentials:
        s3_relation = testing.Relation("cache-config", id=1, remote_app_data=S3_DATA)
    plain_relation = testing.Relation(
        "cache-config", id=2, remote_app_data=SAMPLE_INTEGRATION_DATA
    )

    result = _nginx_config_for([s3_relation, plain_relation], {secret} if share_key else set())

    assert set(result.configs) == {plain_relation.id}
    assert result.pending_s3_relation_ids == {s3_relation.id}
    assert not result.invalid_relation_ids


@pytest.mark.parametrize(
    "bucket, credentials",
    [
        pytest.param("other-bucket", {}, id="credentials for another bucket"),
        pytest.param("example-cache-site", {"access_key": "AK/ID"}, id="unusable access key"),
    ],
)
def test_get_nginx_config_invalid_s3_credentials(bucket: str, credentials: dict):
    """
    arrange: an S3 site with unusable credentials, and a plain site.
    act: get the nginx configuration.
    assert: the S3 site is reported as invalid and skipped, the plain site is kept.
    """
    s3_relation, secret = _s3_relation(
        1, Fernet.generate_key().decode(), bucket=bucket, **credentials
    )
    plain_relation = testing.Relation(
        "cache-config", id=2, remote_app_data=SAMPLE_INTEGRATION_DATA
    )

    result = _nginx_config_for([s3_relation, plain_relation], {secret})

    assert set(result.configs) == {plain_relation.id}
    assert result.invalid_relation_ids == {s3_relation.id}


def test_get_nginx_config_only_invalid_s3_credentials():
    """
    arrange: a single S3 site whose credential secret key cannot be used.
    act: get the nginx configuration.
    assert: IntegrationDataError is raised, and its message does not contain the key.
    """
    relation, secret = _s3_relation(1, Fernet.generate_key().decode(), secret_key="Zx9 Qw7")

    with pytest.raises(IntegrationDataError) as exc_info:
        _nginx_config_for([relation], {secret})

    assert "Zx9" not in str(exc_info.value)
