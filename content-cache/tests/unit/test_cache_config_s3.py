# Copyright 2026 Canonical Ltd.
# See LICENSE file for licensing details.

"""Unit tests for the S3 credentials exchange of the cache-config library."""

import json

import ops
import pytest
from cryptography.fernet import Fernet
from ops import testing
from pydantic import ValidationError

from cache_config.v0.cache_config import (
    CacheConfigProvider,
    CacheConfigRequirer,
    CacheConfigRequirerAppData,
    CacheConfigS3CredentialsError,
    decrypt_s3_credentials,
    encrypt_s3_credentials,
)

REQUIRER_DATA = {
    "backends": ["http://10.0.0.1:80"],
    "fail_timeout": "30s",
    "healthcheck_interval": 1000,
    "healthcheck_path": "/",
    "healthcheck_valid_status": [200],
    "healthcheck_ssl_verify": True,
    "proxy_cache_valid": [],
    "backend_hostname": "radosgw.example.com",
    "s3_bucket": "example-cache-site",
    "s3_endpoint": "http://radosgw.example.com",
    "s3_region": "default",
}

REQUIRER_DATABAG = {
    "backends": '["http://10.0.0.1:80"]',
    "fail_timeout": "30s",
    "healthcheck_interval": "1000",
    "healthcheck_path": "/",
    "healthcheck_valid_status": "[200]",
    "healthcheck_ssl_verify": "true",
    "proxy_cache_valid": "[]",
    "backend_hostname": "radosgw.example.com",
}

PROVIDER_META = {
    "name": "content-cache",
    "provides": {"cache-config": {"interface": "content-cache-config"}},
}
REQUIRER_META = {
    "name": "backend",
    "requires": {"cache-config": {"interface": "content-cache-config", "limit": 1}},
}
S3_FIELDS = {"s3_bucket", "s3_endpoint", "s3_region", "s3_credentials_encrypted"}
S3_ENDPOINT = {"s3_endpoint": "http://radosgw.example.com"}


class _ProviderCharm(ops.CharmBase):
    """Minimal charm using the cache-config provider."""

    def __init__(self, framework: ops.Framework):
        """Initialize the charm.

        Args:
            framework: The ops framework.
        """
        super().__init__(framework)
        self.cache_config = CacheConfigProvider(self)


class _RequirerCharm(ops.CharmBase):
    """Minimal charm using the cache-config requirer."""

    def __init__(self, framework: ops.Framework):
        """Initialize the charm.

        Args:
            framework: The ops framework.
        """
        super().__init__(framework)
        self.cache_config = CacheConfigRequirer(self)


def _provider_context() -> testing.Context[_ProviderCharm]:
    """Return a Scenario context for the provider charm."""
    return testing.Context(_ProviderCharm, meta=PROVIDER_META)


def _requirer_context() -> testing.Context[_RequirerCharm]:
    """Return a Scenario context for the requirer charm."""
    return testing.Context(_RequirerCharm, meta=REQUIRER_META)


def _key_secret(key: str) -> testing.Secret:
    """Return the provider-owned secret holding a relation's S3 encryption key.

    Args:
        key: The Fernet key.
    """
    return testing.Secret(
        tracked_content={"encryption-key": key}, owner="app", label="s3-credentials-key-1"
    )


def test_s3_credentials_encryption_round_trip():
    """
    arrange: S3 credentials encrypted with a Fernet key.
    act: decrypt them with the same key.
    assert: the bucket and keys are returned, the payload is a JSON object with bucket,
        access-key and secret-key, and the secret key is not in plain text.
    """
    key = Fernet.generate_key().decode()

    payload = encrypt_s3_credentials(key, "assets", "AKID", "s3cr3t")

    assert decrypt_s3_credentials(key, payload) == ("assets", "AKID", "s3cr3t")
    assert json.loads(Fernet(key.encode()).decrypt(payload.encode())) == {
        "bucket": "assets",
        "access-key": "AKID",
        "secret-key": "s3cr3t",
    }
    assert "s3cr3t" not in payload


@pytest.mark.parametrize(
    "plaintext, message",
    [
        pytest.param(None, "not encrypted with this key", id="other key"),
        pytest.param(b"not json", "not valid JSON", id="not json"),
        pytest.param(b"[]", "not a JSON object", id="not an object"),
        pytest.param(
            b'{"bucket": "assets", "access-key": "AKID"}',
            r"missing string field\(s\): \['secret-key'\]",
            id="missing secret key",
        ),
        pytest.param(
            b'{"bucket": "assets", "access-key": 1, "secret-key": "s3cr3t"}',
            r"missing string field\(s\): \['access-key'\]",
            id="non-string access key",
        ),
    ],
)
def test_s3_credentials_decryption_failures(plaintext: bytes | None, message: str):
    """
    arrange: a payload encrypted with another key, or with malformed content.
    act: decrypt it.
    assert: CacheConfigS3CredentialsError explains why, without the secret key.
    """
    key = Fernet.generate_key().decode()
    if plaintext is None:
        payload = encrypt_s3_credentials(Fernet.generate_key().decode(), "assets", "A", "s3cr3t")
    else:
        payload = Fernet(key.encode()).encrypt(plaintext).decode()

    with pytest.raises(CacheConfigS3CredentialsError, match=message) as exc_info:
        decrypt_s3_credentials(key, payload)

    assert "s3cr3t" not in str(exc_info.value)


def test_requirer_data_accepts_s3_fields():
    """
    arrange: requirer data with S3 fields and a backend hostname.
    act: validate it.
    assert: the S3 fields are kept.
    """
    data = CacheConfigRequirerAppData(**REQUIRER_DATA, s3_credentials_encrypted="token")

    assert data.s3_bucket == "example-cache-site"
    assert data.s3_endpoint == "http://radosgw.example.com"
    assert data.s3_region == "default"
    assert data.s3_credentials_encrypted == "token"


@pytest.mark.parametrize(
    "overrides, message",
    [
        pytest.param({"s3_bucket": "Bad_Bucket"}, "Bucket name", id="invalid bucket"),
        pytest.param({"s3_bucket": "my..bucket"}, "Bucket name", id="consecutive dots"),
        pytest.param({"s3_region": "us east"}, "Region", id="invalid region"),
        pytest.param({"backend_hostname": None}, "backend_hostname is required", id="hostname"),
        pytest.param(
            {"s3_bucket": None, "s3_credentials_encrypted": "token", "s3_endpoint": None},
            "require s3_bucket",
            id="credentials without bucket",
        ),
        pytest.param({"s3_bucket": None}, "require s3_bucket", id="endpoint without bucket"),
        pytest.param({"s3_endpoint": None}, "s3_endpoint is required", id="no endpoint"),
        pytest.param(
            {"s3_endpoint": "https://radosgw.example.com"},
            r"backend 'http://10.0.0.1:80' does not match s3_endpoint .* scheme \(https\)",
            id="endpoint scheme",
        ),
        pytest.param(
            {"s3_endpoint": "http://other.example.com"},
            "host 'other.example.com' does not match backend_hostname",
            id="endpoint host",
        ),
        pytest.param(
            {"s3_endpoint": "http://radosgw.example.com:8080"},
            r"backend 'http://10.0.0.1:80' does not match s3_endpoint .* port \(8080\)",
            id="endpoint port",
        ),
        pytest.param(
            {
                "backends": ["http://10.0.0.1:80", "http://10.0.0.2:8080"],
                "s3_endpoint": "http://radosgw.example.com",
            },
            r"backend 'http://10.0.0.2:8080' does not match s3_endpoint .* port \(80\)",
            id="one backend on another port",
        ),
        pytest.param(
            {"s3_endpoint": "http://radosgw.example.com/bucket"},
            "host and an optional port only",
            id="endpoint path",
        ),
        pytest.param(
            {"s3_endpoint": "http://radosgw.example.com?x=1"},
            "host and an optional port only",
            id="endpoint query",
        ),
        pytest.param(
            {"s3_endpoint": "http://user@radosgw.example.com"},
            "host and an optional port only",
            id="endpoint user info",
        ),
        pytest.param(
            {"s3_endpoint": "ftp://radosgw.example.com"},
            "host and an optional port only",
            id="endpoint scheme not http",
        ),
        pytest.param(
            {"s3_endpoint": "http://radosgw.example.com:notaport"},
            "Invalid S3 endpoint port",
            id="endpoint invalid port",
        ),
    ],
)
def test_requirer_data_rejects_invalid_s3_fields(overrides: dict, message: str):
    """
    arrange: requirer data with invalid S3 fields.
    act: validate it.
    assert: validation fails with an explicit message.
    """
    with pytest.raises(ValidationError, match=message):
        CacheConfigRequirerAppData(**{**REQUIRER_DATA, **overrides})


@pytest.mark.parametrize(
    "overrides",
    [
        pytest.param({}, id="default http port"),
        pytest.param({"s3_endpoint": "http://RadosGW.example.com:80/"}, id="explicit port"),
        pytest.param(
            {
                "backends": ["https://10.0.0.1:8443", "https://[2001:db8::2]:8443"],
                "s3_endpoint": "https://radosgw.example.com:8443",
            },
            id="several backends on the endpoint's port",
        ),
    ],
)
def test_requirer_data_accepts_s3_endpoint_matching_backends(overrides: dict):
    """
    arrange: an S3 endpoint whose host is backend_hostname, with every backend on its scheme
        and port.
    act: validate the requirer data.
    assert: the data is accepted.
    """
    data = CacheConfigRequirerAppData(**{**REQUIRER_DATA, **overrides})

    assert data.s3_endpoint == overrides.get("s3_endpoint", REQUIRER_DATA["s3_endpoint"])


def test_requirer_publishes_s3_fields():
    """
    arrange: a leader requirer related to the provider.
    act: publish the configuration with S3 fields.
    assert: the S3 fields are in the application databag.
    """
    ctx = _requirer_context()
    relation = testing.Relation("cache-config", remote_app_name="content-cache")
    state = testing.State(leader=True, relations={relation})

    with ctx(ctx.on.update_status(), state) as manager:
        manager.charm.cache_config.publish_cache_config(
            **REQUIRER_DATA, s3_credentials_encrypted="token"
        )
        out = manager.run()

    databag = out.get_relation(relation.id).local_app_data
    assert databag["s3_bucket"] == "example-cache-site"
    assert databag["s3_endpoint"] == "http://radosgw.example.com"
    assert databag["s3_region"] == "default"
    assert databag["s3_credentials_encrypted"] == "token"


def test_requirer_erases_s3_fields_when_unset():
    """
    arrange: a requirer that published S3 fields earlier.
    act: publish the configuration without S3 fields.
    assert: the S3 fields are erased from the application databag.
    """
    ctx = _requirer_context()
    relation = testing.Relation(
        "cache-config",
        remote_app_name="content-cache",
        local_app_data={
            "s3_bucket": "example-cache-site",
            "s3_endpoint": "http://radosgw.example.com",
            "s3_credentials_encrypted": "token",
        },
    )
    state = testing.State(leader=True, relations={relation})
    data = {key: value for key, value in REQUIRER_DATA.items() if not key.startswith("s3_")}

    with ctx(ctx.on.update_status(), state) as manager:
        manager.charm.cache_config.publish_cache_config(**data)
        out = manager.run()

    assert not S3_FIELDS & set(out.get_relation(relation.id).local_app_data)


def test_requirer_reads_s3_encryption_key():
    """
    arrange: the provider shared its key through a secret granted to the requirer.
    act: read the key.
    assert: the key is returned.
    """
    ctx = _requirer_context()
    key = Fernet.generate_key().decode()
    secret = testing.Secret(tracked_content={"encryption-key": key})
    relation = testing.Relation(
        "cache-config",
        remote_app_name="content-cache",
        remote_app_data={"s3_encryption_secret": secret.id},
    )
    state = testing.State(relations={relation}, secrets={secret})

    with ctx(ctx.on.update_status(), state) as manager:
        assert manager.charm.cache_config.get_s3_encryption_key() == key


@pytest.mark.parametrize(
    "remote_app_data",
    [
        pytest.param({}, id="not shared yet"),
        pytest.param({"s3_encryption_secret": "secret:doesnotexist"}, id="unreadable"),
    ],
)
def test_requirer_without_s3_encryption_key(remote_app_data: dict):
    """
    arrange: the provider has not shared a readable key.
    act: read the key.
    assert: None is returned.
    """
    ctx = _requirer_context()
    relation = testing.Relation(
        "cache-config", remote_app_name="content-cache", remote_app_data=remote_app_data
    )
    state = testing.State(relations={relation})

    with ctx(ctx.on.update_status(), state) as manager:
        assert manager.charm.cache_config.get_s3_encryption_key() is None


def test_provider_shares_s3_encryption_secret():
    """
    arrange: a leader provider with a cache-config relation.
    act: share the relation's S3 encryption key.
    assert: an application secret holding a Fernet key is granted to the requirer, and its
        id is published in the application databag.
    """
    ctx = _provider_context()
    relation = testing.Relation("cache-config", remote_app_name="backend")
    state = testing.State(leader=True, relations={relation})

    with ctx(ctx.on.update_status(), state) as manager:
        charm = manager.charm
        charm.cache_config.ensure_s3_encryption_secret(charm.model.get_relation("cache-config"))
        out = manager.run()

    (secret,) = out.secrets
    assert secret.owner == "app"
    assert secret.remote_grants == {relation.id: {"backend"}}
    assert out.get_relation(relation.id).local_app_data == {"s3_encryption_secret": secret.id}
    Fernet(secret.tracked_content["encryption-key"].encode())


def test_provider_keeps_existing_s3_encryption_secret():
    """
    arrange: a relation whose S3 encryption key is already shared.
    act: share the key again.
    assert: the same secret and key are kept.
    """
    ctx = _provider_context()
    secret = _key_secret(Fernet.generate_key().decode())
    relation = testing.Relation(
        "cache-config",
        id=1,
        remote_app_name="backend",
        local_app_data={"s3_encryption_secret": secret.id},
    )
    state = testing.State(leader=True, relations={relation}, secrets={secret})

    with ctx(ctx.on.update_status(), state) as manager:
        charm = manager.charm
        charm.cache_config.ensure_s3_encryption_secret(charm.model.get_relation("cache-config"))
        out = manager.run()

    assert out.secrets == {secret}
    assert out.get_relation(relation.id).local_app_data == {"s3_encryption_secret": secret.id}


def test_provider_follower_does_not_share_s3_encryption_secret():
    """
    arrange: a non-leader provider with a cache-config relation.
    act: share the relation's S3 encryption key.
    assert: no secret is created and nothing is published.
    """
    ctx = _provider_context()
    relation = testing.Relation("cache-config", remote_app_name="backend")
    state = testing.State(leader=False, relations={relation})

    with ctx(ctx.on.update_status(), state) as manager:
        charm = manager.charm
        charm.cache_config.ensure_s3_encryption_secret(charm.model.get_relation("cache-config"))
        out = manager.run()

    assert not out.secrets
    assert not out.get_relation(relation.id).local_app_data


@pytest.mark.parametrize("leader", [True, False])
def test_provider_reads_s3_encryption_key(leader: bool):
    """
    arrange: a relation whose S3 encryption key is shared.
    act: read the key from a leader or a follower.
    assert: every unit can read the key.
    """
    ctx = _provider_context()
    key = Fernet.generate_key().decode()
    relation = testing.Relation("cache-config", id=1, remote_app_name="backend")
    state = testing.State(leader=leader, relations={relation}, secrets={_key_secret(key)})

    with ctx(ctx.on.update_status(), state) as manager:
        assert manager.charm.cache_config.get_s3_encryption_key(relation.id) == key


def test_provider_removes_s3_encryption_secret():
    """
    arrange: a relation whose S3 encryption key is shared.
    act: remove the relation's key.
    assert: the secret is removed.
    """
    ctx = _provider_context()
    secret = _key_secret(Fernet.generate_key().decode())
    state = testing.State(leader=True, secrets={secret})

    with ctx(ctx.on.update_status(), state) as manager:
        manager.charm.cache_config.remove_s3_encryption_secret(1)
        out = manager.run()

    assert not out.secrets


def _provider_state_with_credentials(
    remote_app_data: dict, key: str | None = None
) -> tuple[testing.State, testing.Relation]:
    """Build a provider state with a shared key and requirer data.

    Args:
        remote_app_data: The requirer's application data.
        key: The shared Fernet key, or None when no key is shared.

    Returns:
        The state and its relation.
    """
    relation = testing.Relation(
        "cache-config",
        id=1,
        remote_app_name="backend",
        remote_app_data={**REQUIRER_DATABAG, **remote_app_data},
    )
    secrets = {_key_secret(key)} if key else set()
    return testing.State(leader=True, relations={relation}, secrets=secrets), relation


def test_provider_decrypts_s3_credentials():
    """
    arrange: a requirer sending credentials encrypted with the shared key.
    act: get the relation's S3 credentials.
    assert: the access key and secret key are returned.
    """
    ctx = _provider_context()
    key = Fernet.generate_key().decode()
    payload = encrypt_s3_credentials(key, "assets", "AKID", "s3cr3t")
    state, _ = _provider_state_with_credentials(
        {"s3_bucket": "assets", **S3_ENDPOINT, "s3_credentials_encrypted": payload}, key
    )

    with ctx(ctx.on.update_status(), state) as manager:
        cache_config = manager.charm.cache_config
        data = cache_config.get_requirers_data().requirers[1]
        assert cache_config.get_s3_credentials(1, data) == ("AKID", "s3cr3t")


@pytest.mark.parametrize(
    "remote_app_data, shared_key",
    [
        pytest.param({}, True, id="no S3"),
        pytest.param({"s3_bucket": "assets", **S3_ENDPOINT}, True, id="credentials not sent yet"),
        pytest.param(
            {"s3_bucket": "assets", **S3_ENDPOINT, "s3_credentials_encrypted": "token"},
            False,
            id="no key yet",
        ),
    ],
)
def test_provider_s3_credentials_not_available(remote_app_data: dict, shared_key: bool):
    """
    arrange: a relation without S3, without credentials yet, or without the key yet.
    act: get the relation's S3 credentials.
    assert: None is returned.
    """
    ctx = _provider_context()
    key = Fernet.generate_key().decode() if shared_key else None
    state, _ = _provider_state_with_credentials(remote_app_data, key)

    with ctx(ctx.on.update_status(), state) as manager:
        cache_config = manager.charm.cache_config
        data = cache_config.get_requirers_data().requirers[1]
        assert cache_config.get_s3_credentials(1, data) is None


@pytest.mark.parametrize(
    "bucket, other_key, message",
    [
        pytest.param("other-bucket", False, "another bucket", id="other bucket"),
        pytest.param("assets", True, "not encrypted with this key", id="other key"),
    ],
)
def test_provider_rejects_invalid_s3_credentials(bucket: str, other_key: bool, message: str):
    """
    arrange: credentials encrypted for another bucket, or with another key.
    act: get the relation's S3 credentials.
    assert: CacheConfigS3CredentialsError explains the problem.
    """
    ctx = _provider_context()
    key = Fernet.generate_key().decode()
    encryption_key = Fernet.generate_key().decode() if other_key else key
    payload = encrypt_s3_credentials(encryption_key, bucket, "AKID", "s3cr3t")
    state, _ = _provider_state_with_credentials(
        {"s3_bucket": "assets", **S3_ENDPOINT, "s3_credentials_encrypted": payload}, key
    )

    with ctx(ctx.on.update_status(), state) as manager:
        cache_config = manager.charm.cache_config
        data = cache_config.get_requirers_data().requirers[1]
        with pytest.raises(CacheConfigS3CredentialsError, match=message):
            cache_config.get_s3_credentials(1, data)


def test_provider_loads_s3_fields():
    """
    arrange: a requirer publishing S3 fields.
    act: load the requirers' data.
    assert: the S3 fields are part of the validated data.
    """
    ctx = _provider_context()
    state, relation = _provider_state_with_credentials(
        {"s3_bucket": "example-cache-site", **S3_ENDPOINT, "s3_credentials_encrypted": "token"}
    )

    with ctx(ctx.on.update_status(), state) as manager:
        data = manager.charm.cache_config.get_requirers_data()

    requirer = data.requirers[relation.id]
    assert requirer.s3_bucket == "example-cache-site"
    assert requirer.s3_endpoint == "http://radosgw.example.com"
    assert requirer.s3_region is None
    assert requirer.s3_credentials_encrypted == "token"
