# Copyright 2025 Canonical Ltd.
# See LICENSE file for licensing details.

"""The charm state and configurations."""

import dataclasses
import ipaddress
import logging
import re
import typing

import ops
import pydantic
from pydantic.dataclasses import dataclass as pydantic_dataclass

from cache_config.v0.cache_config import (
    CacheConfigProvider,
    CacheConfigRequirerAppData,
    CacheConfigS3CredentialsError,
    parse_requirer_app_data,
)
from errors import ConfigurationError, IntegrationDataError

logger = logging.getLogger(__name__)

CACHE_CONFIG_INTEGRATION_NAME = "cache-config"
CLIENT_IP_HASH_SALT_CONFIG_NAME = "client-ip-hash-salt"

_URL_ADAPTER: pydantic.TypeAdapter[pydantic.AnyHttpUrl] = pydantic.TypeAdapter(pydantic.AnyHttpUrl)

_SALT_DISALLOWED_CHARACTERS = frozenset({'"', "\\", "$"})

DEFAULT_S3_REGION = "us-east-1"
# The access key appears verbatim in the Authorization header, inside the
# "Credential=<access key>/<scope>" field, so "/", "," and whitespace are not allowed.
_S3_ACCESS_KEY_PATTERN = r"^[A-Za-z0-9._~+=-]{1,128}$"
_S3_SECRET_KEY_PATTERN = re.compile(r"[\x21-\x7e]{1,256}")


def get_client_ip_hash_salt(charm: ops.CharmBase) -> str | None:
    """Return and validate the configured client IP hash salt.

    Args:
        charm: The charm to read configuration from.

    Raises:
        ConfigurationError: The salt secret is missing, inaccessible, or contains an
            invalid value.

    Returns:
        The salt string, or None if client IP hashing is not enabled.
    """
    secret_uri = typing.cast("str | None", charm.config.get(CLIENT_IP_HASH_SALT_CONFIG_NAME))
    if secret_uri is None:
        return None
    if not secret_uri.strip():
        raise ConfigurationError(
            f"The {CLIENT_IP_HASH_SALT_CONFIG_NAME} config must reference a valid secret URI, "
            "not a blank value."
        )

    try:
        secret_content = charm.model.get_secret(id=secret_uri).get_content(refresh=True)
    except (ops.SecretNotFoundError, ops.ModelError) as exc:
        raise ConfigurationError(
            f"The {CLIENT_IP_HASH_SALT_CONFIG_NAME} secret does not exist or cannot be accessed."
        ) from exc

    salt = secret_content.get("salt")
    if not isinstance(salt, str) or not salt.strip():
        raise ConfigurationError(
            f"The {CLIENT_IP_HASH_SALT_CONFIG_NAME} secret must contain a non-empty 'salt' value."
        )
    if any(
        character in _SALT_DISALLOWED_CHARACTERS or ord(character) < 32 or ord(character) == 127
        for character in salt
    ):
        raise ConfigurationError(
            f"The {CLIENT_IP_HASH_SALT_CONFIG_NAME} secret must not contain control "
            "characters, double quotes, backslashes, or dollar signs."
        )
    return salt


def is_client_ip_hash_salt_secret(charm: ops.CharmBase, secret_id: str) -> bool:
    """Check whether a secret ID is the configured client-ip-hash-salt secret.

    Args:
        charm: The charm to read configuration from.
        secret_id: The ID of the secret to check (e.g. from a SecretChangedEvent).

    Returns:
        True if secret_id refers to the secret configured as client-ip-hash-salt,
        False otherwise (including when the configured secret cannot be resolved).
    """
    secret_uri = typing.cast("str | None", charm.config.get(CLIENT_IP_HASH_SALT_CONFIG_NAME))
    if not secret_uri:
        return False
    try:
        return charm.model.get_secret(id=secret_uri).id == secret_id
    except (ops.SecretNotFoundError, ops.ModelError):
        return False


class HealthcheckConfig(pydantic.BaseModel):
    """Represents the configuration for healthchecks.

    Attributes:
        interval: The time between two healthchecks, in milliseconds.
        path: The path to check on the backends for health.
        valid_status: HTTP status codes considered as valid during health checks.
        ssl_verify: Should we check SSL certificates during health checks.
    """

    model_config = pydantic.ConfigDict(frozen=True)

    interval: int
    path: str
    valid_status: tuple[int, ...]
    ssl_verify: bool


class S3Config(pydantic.BaseModel):
    """Represents the S3 configuration for signing requests to the backends.

    The bucket and region are validated by the cache-config library.

    Attributes:
        bucket: The S3 bucket objects are served from.
        region: The region used in the request signature.
        access_key: The S3 access key.
        secret_key: The S3 secret key.
    """

    model_config = pydantic.ConfigDict(frozen=True)

    bucket: str
    region: str = DEFAULT_S3_REGION
    access_key: typing.Annotated[str, pydantic.StringConstraints(pattern=_S3_ACCESS_KEY_PATTERN)]
    secret_key: pydantic.SecretStr

    @pydantic.field_validator("secret_key")
    @classmethod
    def _validate_secret_key(cls, value: pydantic.SecretStr) -> pydantic.SecretStr:
        """Validate the secret key is printable ASCII without whitespace.

        Args:
            value: The secret key.

        Raises:
            ValueError: The secret key contains non-allowed characters.

        Returns:
            The value after validation.
        """
        if _S3_SECRET_KEY_PATTERN.fullmatch(value.get_secret_value()) is None:
            raise ValueError("Secret key contains non-allowed characters")
        return value


class LocationConfig(pydantic.BaseModel):
    """Represents the configuration for a location.

    Attributes:
        backends: The backend URLs for this configuration.
        fail_timeout: The time to wait before using a backend after failure.
        proxy_cache_valid: The cache valid duration.
        healthcheck_config: The healthcheck configuration.
        backend_hostname: Hostname used for backend SNI, Host header, and (combined with the
            port) as the nginx log filename stem.
        cache_inactive: Time after which an unaccessed item is evicted from the disk cache.
        cache_max_size: Maximum total disk size for the cache; empty string means no limit.
        s3: The S3 configuration used to sign backend requests, or None for anonymous
            requests.
    """

    model_config = pydantic.ConfigDict(frozen=True)

    backends: tuple[pydantic.AnyHttpUrl, ...]
    fail_timeout: str
    proxy_cache_valid: tuple[str, ...]
    healthcheck_config: HealthcheckConfig
    backend_hostname: str = ""
    cache_inactive: str = "10m"
    cache_max_size: str = ""
    s3: S3Config | None = None

    @classmethod
    def from_integration_data(cls, data: typing.Mapping[str, str]) -> "LocationConfig":
        """Build a LocationConfig from raw cache-config relation data.

        Decodes and validates using the cache_config library, so the wire format is
        understood in one place rather than duplicated here.

        Args:
            data: Raw relation data (e.g. ``ops.RelationDataContent`` or a plain dict),
                keyed by the same field names ``CacheConfigRequirerAppData`` uses.

        Raises:
            IntegrationDataError: The data fails the library's validation.

        Returns:
            The equivalent LocationConfig.
        """
        try:
            app_data = parse_requirer_app_data(data)
        except pydantic.ValidationError as exc:
            raise IntegrationDataError(str(exc)) from exc
        return _to_location_config(app_data)


def _to_location_config(
    data: CacheConfigRequirerAppData, s3_credentials: tuple[str, str] | None = None
) -> LocationConfig:
    """Convert validated cache-config requirer data into nginx_manager's rendering shape.

    Args:
        data: The validated requirer app data for one relation.
        s3_credentials: The decrypted (access key, secret key), when the relation sets
            s3_bucket.

    Returns:
        The equivalent LocationConfig.

    Raises:
        IntegrationDataError: The data cannot be converted into a LocationConfig.
    """
    try:
        return LocationConfig(
            backends=tuple(_URL_ADAPTER.validate_python(backend) for backend in data.backends),
            fail_timeout=data.fail_timeout,
            proxy_cache_valid=tuple(data.proxy_cache_valid),
            healthcheck_config=HealthcheckConfig(
                interval=data.healthcheck_interval,
                path=data.healthcheck_path,
                valid_status=tuple(data.healthcheck_valid_status),
                ssl_verify=data.healthcheck_ssl_verify,
            ),
            backend_hostname=data.backend_hostname or "",
            cache_inactive=data.cache_inactive,
            cache_max_size=data.cache_max_size,
            s3=_to_s3_config(data, s3_credentials),
        )
    except pydantic.ValidationError as exc:
        raise IntegrationDataError(str(exc)) from exc


def _to_s3_config(
    data: CacheConfigRequirerAppData, s3_credentials: tuple[str, str] | None
) -> S3Config | None:
    """Build the S3 configuration of a relation.

    Args:
        data: The validated requirer app data for one relation.
        s3_credentials: The decrypted (access key, secret key), if any.

    Raises:
        IntegrationDataError: The keys contain characters that cannot be used in the
            signature. The error message never contains the keys.

    Returns:
        The S3 configuration, or None when the relation does not set s3_bucket.
    """
    if not data.s3_bucket or s3_credentials is None:
        return None
    access_key, secret_key = s3_credentials
    try:
        return S3Config(
            bucket=data.s3_bucket,
            region=data.s3_region or DEFAULT_S3_REGION,
            access_key=access_key,
            secret_key=secret_key,  # type: ignore[arg-type]
        )
    except pydantic.ValidationError as exc:
        # The error input is deliberately left out: it may be the secret key.
        fields = sorted({str(error["loc"][0]) for error in exc.errors()})
        raise IntegrationDataError(f"Invalid S3 credentials: {fields}") from None


RelationId = int
NginxConfig = dict[RelationId, LocationConfig]


@pydantic_dataclass(frozen=True)
class NginxConfigResult:  # pylint: disable=too-few-public-methods
    """Valid nginx configuration and relations with invalid cache-config data."""

    configs: NginxConfig
    invalid_relation_ids: set[int]
    pending_s3_relation_ids: set[int] = dataclasses.field(default_factory=set)


def get_nginx_config(cache_config: CacheConfigProvider) -> NginxConfigResult:
    """Get the nginx locations configuration from cache-config integration data.

    Relations with invalid data, including S3 credentials that cannot be decrypted or used,
    are skipped so that they do not block valid ones. Their published cache backend is
    cleared so no traffic is routed to a relation whose configuration could not be applied.

    Relations setting s3_bucket whose credentials (or this unit's copy of the decryption key)
    are not available yet are left out too, so that they are never served with anonymous
    backend requests, and are reported as pending.

    Args:
        cache_config: The charm's CacheConfigProvider instance.

    Raises:
        IntegrationDataError: All relations with data failed validation.

    Returns:
        The valid configurations, and the ids of relations with invalid data or waiting for
        S3 credentials.
    """
    requirers_data = cache_config.get_requirers_data()
    invalid_relation_ids = set(requirers_data.invalid_relation_ids)
    pending_s3_relation_ids: set[int] = set()
    configs: NginxConfig = {}
    for rel_id, data in requirers_data.requirers.items():
        try:
            s3_credentials = cache_config.get_s3_credentials(rel_id, data)
            if data.s3_bucket and s3_credentials is None:
                logger.info("Relation %s is waiting for S3 credentials", rel_id)
                pending_s3_relation_ids.add(rel_id)
                continue
            configs[rel_id] = _to_location_config(data, s3_credentials)
        except (CacheConfigS3CredentialsError, IntegrationDataError) as exc:
            logger.warning("Invalid cache-config data from relation %s: %s", rel_id, exc)
            invalid_relation_ids.add(rel_id)

    if invalid_relation_ids:
        if not configs and not pending_s3_relation_ids:
            raise IntegrationDataError(
                f"Invalid cache-config data for relation(s): {sorted(invalid_relation_ids)}"
            )
        logger.warning(
            "Ignoring invalid cache-config data for relation(s): %s",
            sorted(invalid_relation_ids),
        )
        for relation_id in invalid_relation_ids:
            cache_config.clear_cache_backend(relation_id)
    if not configs:
        logger.info("Found no configuration integrations")
    return NginxConfigResult(
        configs=configs,
        invalid_relation_ids=invalid_relation_ids,
        pending_s3_relation_ids=pending_s3_relation_ids,
    )


def get_cache_backend_url(
    charm: ops.CharmBase,
    relation: ops.Relation,
    port: int,
    has_cache_cert: bool = False,
) -> str | None:
    """Return the cache-backend URL for a given relation and port.

    Args:
        charm: The charm instance used to look up the binding address.
        relation: The relation to get the binding address for.
        port: The nginx listening port allocated for this relation.
        has_cache_cert: Whether a TLS termination cert is present, determines
            whether to use https or http in the returned URL.

    Returns:
        A URL in the form protocol://ip:port. IPv6 addresses are bracketed.
        None when the relation has no usable IP binding address.
    """
    bind_address = charm.model.get_binding(relation).network.bind_address
    if isinstance(bind_address, (ipaddress.IPv4Address, ipaddress.IPv6Address)):
        ip = bind_address
    else:
        try:
            ip = ipaddress.ip_address(str(bind_address).strip())
        except ValueError:
            logger.warning(
                "No usable bind address for relation %s: %r",
                relation.id,
                bind_address,
            )
            return None
    host = f"[{ip.compressed}]" if ip.version == 6 else ip.compressed
    protocol = "https" if has_cache_cert else "http"
    return f"{protocol}://{host}:{port}"
