# Copyright 2026 Canonical Ltd.
# See LICENSE file for licensing details.

"""Cache-config interface library.

This library implements both sides of the `content-cache-config` interface. Requirer charms
publish backend origins, healthcheck parameters, and caching rules. The content-cache provider
reads this configuration and publishes the URL that serves each relation.

## Getting Started

This library is distributed as a Python package from the content-cache operator repository.
Add a commit-pinned git dependency to the requirer charm with UV:

```shell
repository="git+https://github.com/canonical/content-cache-operator.git@<commit>"
uv add "${repository}#subdirectory=libs/cache-config"
```

The charm's `uv.lock` records the resolved commit. External consumers must include `git` in
the charm part's build packages so Charmcraft can install the dependency during packing. See
[Manage git dependencies](https://canonical.com/juju/docs/charmlibs/how-to/manage-libraries/#manage-git-dependencies)
for the complete workflow.

In the `metadata.yaml` of the requirer charm, add the following:

```yaml
requires:
    cache-config:
        interface: content-cache-config
        limit: 1
```

Then, initialise the requirer and publish the cache configuration whenever the backend
configuration changes. The library does not register event observers itself, so publish on
config changes, leader election, and relation creation as well:

```python
import ops

from cache_config.v0.cache_config import (
    CACHE_CONFIG_RELATION_NAME,
    CacheConfigRequirer,
    InvalidCacheBackendsDataError,
)


class RequirerCharm(ops.CharmBase):
    def __init__(self, *args):
        super().__init__(*args)
        self.cache_config = CacheConfigRequirer(self)
        self.framework.observe(self.on.config_changed, self._publish_cache_config)
        self.framework.observe(self.on.leader_elected, self._publish_cache_config)
        self.framework.observe(
            self.on[CACHE_CONFIG_RELATION_NAME].relation_created,
            self._publish_cache_config,
        )
        self.framework.observe(
            self.on[CACHE_CONFIG_RELATION_NAME].relation_changed,
            self._on_cache_config_relation_changed,
        )

    def _publish_cache_config(self, _: ops.EventBase) -> None:
        self.cache_config.publish_cache_config(
            backends=["http://10.0.0.1:80"],
            fail_timeout="30s",
            healthcheck_interval=2000,
            healthcheck_path="/",
            healthcheck_valid_status=[200],
            healthcheck_ssl_verify=True,
            proxy_cache_valid=["200 1h"],
        )

    def _on_cache_config_relation_changed(self, _: ops.RelationChangedEvent) -> None:
        try:
            provider_data = self.cache_config.fetch_provider_units_data()
        except InvalidCacheBackendsDataError:
            return
        if provider_data.cache_backends:
            cache_backend_hosts = provider_data.cache_backend_hosts
            cache_backend_ports = provider_data.cache_backend_ports
```

`publish_cache_config` validates the data before writing it to the application databag. It
does nothing when the relation is absent or the unit is not the leader.

## Using the library as the provider

The provider charm should expose the interface as shown below:

```yaml
provides:
    cache-config:
        interface: content-cache-config
```

The provider class supports multiple requirers. Initialise `CacheConfigProvider`, read
the validated configuration for each relation, and publish the cache backend URL for that
relation. Relations whose data fails validation are reported separately in
`invalid_relation_ids` instead of blocking the others:

```python
from ops import CharmBase

from cache_config.v0.cache_config import CacheConfigProvider


class ContentCacheCharm(CharmBase):
    def __init__(self, *args):
        super().__init__(*args)
        self.cache_config = CacheConfigProvider(self)

    def _reconcile(self) -> None:
        requirers_data = self.cache_config.get_requirers_data()
        for relation_id, configuration in requirers_data.requirers.items():
            cache_backend_url = self._configure_backend(configuration)
            self.cache_config.publish_cache_backend(relation_id, cache_backend_url)
        for relation_id in requirers_data.invalid_relation_ids:
            self.cache_config.clear_cache_backend(relation_id)
```

## Private S3 backends

When the backends are a private S3 bucket, the requirer also sends the bucket and its
credentials, so that content-cache signs its backend requests. The requirer usually consumes
content-cache's offer from another model, and Juju does not let the consuming side of a
cross-model relation share a secret with the offering side. So, for each relation:

1. The provider shares a Fernet key through a Juju secret granted to the relation, whose ID it
   publishes as `s3_encryption_secret` (`CacheConfigProvider.ensure_s3_encryption_secret`).
2. The requirer reads the key (`CacheConfigRequirer.get_s3_encryption_key`) and publishes
   `s3_bucket`, `s3_endpoint`, `s3_region` and the credentials encrypted with it
   (`encrypt_s3_credentials`, published as `s3_credentials_encrypted`).
3. The provider decrypts them (`CacheConfigProvider.get_s3_credentials`, with the relation's
   data from `get_requirers_data`).

The provider signs requests for the backends, so they must all be servers of `s3_endpoint`:
its host must be `backend_hostname`, and every backend must use its scheme and port. Both
sides reject data that does not match.

```python
key = self.cache_config.get_s3_encryption_key()
self.cache_config.publish_cache_config(
    ...,
    s3_bucket=bucket,
    s3_endpoint=endpoint,
    s3_region=region,
    s3_credentials_encrypted=(
        encrypt_s3_credentials(key, bucket, access_key, secret_key) if key else None
    ),
)
```

## Maintaining this library

This module is the single source of truth; do not add vendored copies. The charms in this
monorepo install the package from `libs/cache-config` through a local UV source, while external
charms use a commit-pinned git dependency. Increment `LIBPATCH` for a backwards-compatible
change and the package's major version together with `LIBAPI` for a breaking change.
"""

import dataclasses
import ipaddress
import json
import logging
import re
import typing
import urllib.parse

import ops
from cryptography.fernet import Fernet, InvalidToken
from ops.framework import Object
from ops.model import RelationDataTypeError
from pydantic import (
    AfterValidator,
    AnyHttpUrl,
    BeforeValidator,
    ConfigDict,
    Field,
    TypeAdapter,
    ValidationError,
    field_validator,
    model_validator,
)
from pydantic.dataclasses import dataclass as pydantic_dataclass
from validators import hostname as validators_hostname

# Interface API/patch version. The distribution version lives in pyproject.toml.
LIBAPI = 0
LIBPATCH = 1

logger = logging.getLogger(__name__)

CACHE_CONFIG_RELATION_NAME = "cache-config"
_CACHE_BACKEND_FIELD_NAME = "cache-backend"
S3_BUCKET_FIELD_NAME = "s3_bucket"
S3_ENDPOINT_FIELD_NAME = "s3_endpoint"
S3_CREDENTIALS_ENCRYPTED_FIELD_NAME = "s3_credentials_encrypted"
S3_ENCRYPTION_SECRET_FIELD_NAME = "s3_encryption_secret"  # nosec B105: a databag field name
_S3_ENCRYPTION_KEY_SECRET_FIELD = "encryption-key"  # nosec B105: a secret field name

_DEFAULT_CACHE_INACTIVE = "10m"
_DEFAULT_CACHE_MAX_SIZE = ""

_MIN_STATUS_CODE = 100
_MAX_STATUS_CODE = 599

# nginx's ngx_parse_time/ngx_parse_size accept only ASCII digits. \d also matches
# Unicode decimal digits, which int() accepts but nginx rejects, so use [0-9] to match
# the removed backend-config _DIGITS_PATTERN.
_NGINX_TIME_PATTERN = re.compile(r"[0-9]+[dhms]")
_NGINX_SIZE_PATTERN = re.compile(r"[0-9]+[kmgKMG]")
# Flags included, so that this library rejects exactly what the provider rejects. It is
# deliberately not an RFC 3986 path grammar: percent-encoding is not accepted, and
# Python's \w is Unicode-aware.
_PATH_PATTERN = re.compile(r"[/\w.\-~!$&'()*+,;=:@]+", re.IGNORECASE)
_URL_ADAPTER: TypeAdapter[AnyHttpUrl] = TypeAdapter(AnyHttpUrl)
# S3 bucket naming rules (path-style addressing), and the region characters content-cache
# can embed in its signing configuration.
_S3_BUCKET_PATTERN = re.compile(r"[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]")
_S3_REGION_PATTERN = re.compile(r"[A-Za-z0-9_-]{1,64}")
_DEFAULT_PORTS = {"http": 80, "https": 443}


class CacheConfigError(Exception):
    """Base error for the cache-config interface library."""


class CacheConfigRelationDataError(CacheConfigError):
    """Raised when cache-config relation data fails validation on write."""


# Backwards-compatible aliases for the pre-merge exception names.
CacheConfigInvalidRelationDataError = CacheConfigRelationDataError
CacheConfigIntegrationDataError = CacheConfigRelationDataError


class InvalidCacheBackendDataError(CacheConfigError):
    """Raised when a cache-backend URL is invalid on publication."""


class InvalidCacheBackendsDataError(CacheConfigError):
    """Raised when the provider units' cache_backend data is invalid as a whole."""


class CacheConfigS3CredentialsError(CacheConfigError):
    """Raised when a requirer's S3 credentials cannot be decrypted or are inconsistent."""


def _encode(value: typing.Any) -> str:
    """Encode a field value for the cache-config databag.

    Strings are written as-is because content-cache reads them raw; None is encoded as the
    empty string, which erases the key from the databag, whereas the JSON literal ``null``
    would be written through and accepted by content-cache as a legitimate value;
    everything else is JSON encoded.

    Args:
        value: The value to encode.

    Returns:
        The databag representation of the value.
    """
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    return json.dumps(value)


def _decode(value: str) -> typing.Any:
    """Decode a field value from the cache-config databag.

    Only list fields are JSON encoded on the wire. Scalars stay raw so that a string such
    as a numeric hostname is not silently converted to a different type; Pydantic coerces
    raw booleans and integers for their declared fields. This is deliberately not a full
    JSON decoder: decoding scalars would break compatibility with databags written by
    older versions of the library, which store scalar values as raw strings.

    Args:
        value: The raw databag value.

    Returns:
        The decoded list, or the raw string for every other value.
    """
    value = value.strip()
    try:
        decoded = json.loads(value)
    except (ValueError, RecursionError):
        return value
    return decoded if isinstance(decoded, list) else value


def _validate_nginx_time(value: str) -> str:
    """Validate an nginx time string, for example "30s".

    Args:
        value: The value to validate.

    Raises:
        ValueError: When the value is not a positive integer followed by d, h, m or s.

    Returns:
        The validated value.
    """
    if not _NGINX_TIME_PATTERN.fullmatch(value) or int(value[:-1]) < 1:
        raise ValueError(
            f"Time must be a positive integer followed by d, h, m or s, got: {value!r}"
        )
    return value


def _validate_nginx_size(value: str) -> str:
    """Validate an nginx size string, for example "512m".

    The empty string means "no limit" and is accepted unchanged, mirroring content-cache's
    handling of an unset ``cache_max_size``.

    Args:
        value: The value to validate.

    Raises:
        ValueError: When the value is non-empty and not a positive integer followed by
            k, m or g (case-insensitive).

    Returns:
        The validated value.
    """
    if value == "":
        return value
    if not _NGINX_SIZE_PATTERN.fullmatch(value) or int(value[:-1]) < 1:
        raise ValueError(f"Size must be a positive integer followed by k, m or g, got: {value!r}")
    return value


def _validate_http_url(value: str) -> str:
    """Validate that the value is an HTTP or HTTPS URL.

    Args:
        value: The value to validate.

    Raises:
        ValueError: When the value is not a valid HTTP(S) URL.

    Returns:
        The validated value.
    """
    try:
        _URL_ADAPTER.validate_python(value)
    except ValidationError as exc:
        raise ValueError(f"Invalid backend URL: {value!r}") from exc
    return value


def _validate_path(value: str) -> str:
    """Validate a URL path against the characters content-cache accepts.

    Args:
        value: The value to validate.

    Raises:
        ValueError: When the value is empty or contains disallowed characters.

    Returns:
        The validated value.
    """
    if not value or _PATH_PATTERN.fullmatch(value) is None:
        raise ValueError(f"Path contains non-allowed character: {value!r}")
    return value


def _validate_proxy_cache_valid(value: str) -> str:
    """Validate a proxy_cache_valid entry, for example "200 301 1h".

    Args:
        value: The value to validate.

    Raises:
        ValueError: When the entry has no status code, or an invalid code or time.

    Returns:
        The validated value.
    """
    # split(" ") rather than split(): content-cache splits on a single space, so an entry
    # like "200  1h" is rejected there. Splitting on arbitrary whitespace here would accept
    # it and move the failure to the remote charm.
    tokens = value.split(" ")
    if len(tokens) < 2:
        raise ValueError(
            f"proxy_cache_valid requires at least one status code and a time: {value!r}"
        )
    status_codes, time_str = tokens[:-1], tokens[-1]
    # int() mirrors content-cache's _check_status_code, which means nginx's "any" keyword
    # ("proxy_cache_valid any 1h") is unsupported by the provider and so rejected here too.
    for code_str in status_codes:
        try:
            code = int(code_str)
        except ValueError as exc:
            raise ValueError(
                f"Non-integer status code in proxy_cache_valid: {code_str!r}"
            ) from exc
        if code < _MIN_STATUS_CODE or code > _MAX_STATUS_CODE:
            raise ValueError(f"Invalid status code in proxy_cache_valid: {code}")
    _validate_nginx_time(time_str)
    return value


def _validate_s3_bucket(value: str) -> str:
    """Validate an S3 bucket name for path-style addressing.

    Args:
        value: The value to validate.

    Raises:
        ValueError: When the bucket name is invalid.

    Returns:
        The validated value.
    """
    if _S3_BUCKET_PATTERN.fullmatch(value) is None or ".." in value:
        raise ValueError(
            "Bucket name must be 3-63 characters of lowercase letters, digits, dots and "
            f"hyphens, starting and ending with a letter or digit: {value!r}"
        )
    return value


def _validate_s3_endpoint(value: str) -> str:
    """Validate an S3 endpoint URL.

    Args:
        value: The value to validate.

    Raises:
        ValueError: When the value is not an http(s) URL made of a host and an optional
            port only.

    Returns:
        The validated value.
    """
    url = urllib.parse.urlsplit(value)
    try:
        url.port  # noqa: B018 - raises ValueError on an invalid port
    except ValueError as exc:
        raise ValueError(f"Invalid S3 endpoint port: {value!r}") from exc
    if (
        url.scheme not in _DEFAULT_PORTS
        or not url.hostname
        or url.username is not None
        or url.path not in ("", "/")
        or url.query
        or url.fragment
    ):
        raise ValueError(
            f"S3 endpoint must be an http or https URL with a host and an optional port only: "
            f"{value!r}"
        )
    return value


def _url_port(url: urllib.parse.SplitResult) -> int:
    """Return the explicit port of a URL, or the default port of its scheme.

    Args:
        url: The parsed URL.

    Returns:
        The port.
    """
    return url.port or _DEFAULT_PORTS[url.scheme]


def _validate_s3_region(value: str) -> str:
    """Validate an S3 region.

    Args:
        value: The value to validate.

    Raises:
        ValueError: When the region contains other characters than letters, digits, _ or -.

    Returns:
        The validated value.
    """
    if _S3_REGION_PATTERN.fullmatch(value) is None:
        raise ValueError(f"Region must be letters, digits, '_' or '-' only: {value!r}")
    return value


def encrypt_s3_credentials(key: str, bucket: str, access_key: str, secret_key: str) -> str:
    """Encrypt S3 credentials with the key shared by the provider.

    The bucket is part of the encrypted payload, and the provider checks that it matches
    ``s3_bucket``, so the payload cannot be reused for another bucket.

    Args:
        key: The Fernet key read with ``CacheConfigRequirer.get_s3_encryption_key``.
        bucket: The S3 bucket the credentials are for.
        access_key: The S3 access key.
        secret_key: The S3 secret key.

    Returns:
        The encrypted credentials, to publish as ``s3_credentials_encrypted``.
    """
    plaintext = json.dumps({"bucket": bucket, "access-key": access_key, "secret-key": secret_key})
    return Fernet(key.encode("ascii")).encrypt(plaintext.encode()).decode("ascii")


def decrypt_s3_credentials(key: str, payload: str) -> tuple[str, str, str]:
    """Decrypt credentials encrypted with ``encrypt_s3_credentials``.

    Error messages never contain the key, the payload or the decrypted values.

    Args:
        key: The Fernet key.
        payload: The encrypted credentials.

    Raises:
        CacheConfigS3CredentialsError: The payload cannot be decrypted with this key, or the
            decrypted content is not the expected JSON object.

    Returns:
        The (bucket, access key, secret key) tuple.
    """
    try:
        plaintext = Fernet(key.encode("ascii")).decrypt(payload.encode("ascii"))
    except (InvalidToken, ValueError) as exc:
        raise CacheConfigS3CredentialsError(
            "Unable to decrypt S3 credentials: they were not encrypted with this key"
        ) from exc
    try:
        content = json.loads(plaintext)
    except ValueError:
        raise CacheConfigS3CredentialsError(
            "Decrypted S3 credentials are not valid JSON"
        ) from None
    if not isinstance(content, dict):
        raise CacheConfigS3CredentialsError("Decrypted S3 credentials are not a JSON object")
    fields = ("bucket", "access-key", "secret-key")
    if missing := [field for field in fields if not isinstance(content.get(field), str)]:
        raise CacheConfigS3CredentialsError(
            f"Decrypted S3 credentials are missing string field(s): {missing}"
        )
    return typing.cast(tuple[str, str, str], tuple(content[field] for field in fields))


def _default_cache_inactive(value: typing.Any) -> typing.Any:
    """Return the default for a blank cache-inactive value.

    The previous content-cache provider treated a blank value as unset:
    ``data.get("cache_inactive", "10m").strip() or "10m"``. Keep accepting legacy
    databags that contain only whitespace.
    """
    if not isinstance(value, str):
        return value
    return value.strip() or _DEFAULT_CACHE_INACTIVE


_Backend = typing.Annotated[str, AfterValidator(_validate_http_url)]
_StatusCode = typing.Annotated[int, Field(ge=_MIN_STATUS_CODE, le=_MAX_STATUS_CODE)]
_ProxyCacheValid = typing.Annotated[str, AfterValidator(_validate_proxy_cache_valid)]


@pydantic_dataclass(frozen=True)
class CacheConfigRequirerAppData:
    """Requirer application databag schema.

    Attributes:
        backends: Backend URLs content-cache proxies to. All must share one scheme.
        fail_timeout: Time before a backend is considered unavailable after a failure.
        healthcheck_interval: Time between two healthchecks, in milliseconds.
        healthcheck_path: The path checked on the backends.
        healthcheck_valid_status: HTTP status codes considered healthy.
        healthcheck_ssl_verify: Whether to verify backend TLS certificates when checking.
        proxy_cache_valid: nginx cache validity rules. Empty means no rules are emitted.
        backend_hostname: SNI hostname for backend TLS. Required for https backends.
        cache_inactive: Time after which an unaccessed cached item is evicted from disk.
        cache_max_size: Maximum total disk space used by the cache. Empty means no limit.
        s3_bucket: Private S3 bucket the provider signs its backend requests for. Requires
            backend_hostname, which is part of the signature, and s3_endpoint.
        s3_endpoint: The S3 endpoint URL. Requests are signed for the backends, so its host
            must be backend_hostname, and every backend must use its scheme and port.
            Requires s3_bucket.
        s3_region: Region used in the S3 signature. None means the provider's default.
        s3_credentials_encrypted: The bucket's credentials, encrypted with
            ``encrypt_s3_credentials``. Requires s3_bucket.
    """

    backends: typing.Annotated[list[_Backend], Field(min_length=1)]
    fail_timeout: typing.Annotated[str, AfterValidator(_validate_nginx_time)]
    healthcheck_interval: typing.Annotated[int, Field(gt=0)]
    healthcheck_path: typing.Annotated[str, AfterValidator(_validate_path)]
    healthcheck_valid_status: typing.Annotated[list[_StatusCode], Field(min_length=1)]
    healthcheck_ssl_verify: bool
    proxy_cache_valid: list[_ProxyCacheValid]
    backend_hostname: str | None = None
    cache_inactive: typing.Annotated[
        str,
        BeforeValidator(_default_cache_inactive),
        AfterValidator(_validate_nginx_time),
    ] = _DEFAULT_CACHE_INACTIVE
    cache_max_size: typing.Annotated[str, AfterValidator(_validate_nginx_size)] = (
        _DEFAULT_CACHE_MAX_SIZE
    )
    s3_bucket: typing.Annotated[str, AfterValidator(_validate_s3_bucket)] | None = None
    s3_endpoint: typing.Annotated[str, AfterValidator(_validate_s3_endpoint)] | None = None
    s3_region: typing.Annotated[str, AfterValidator(_validate_s3_region)] | None = None
    s3_credentials_encrypted: str | None = None

    @field_validator("backend_hostname")
    @classmethod
    def _validate_backend_hostname(cls, value: str | None) -> str | None:
        """Validate the optional backend hostname with ``validators.hostname``."""
        if value and not validators_hostname(value, may_have_port=False):
            raise ValueError(f"Invalid hostname: {value!r}")
        return value

    @model_validator(mode="after")
    def _validate_backends_and_hostname(self) -> "CacheConfigRequirerAppData":
        """Validate backend schemes, the backend hostname and the S3 fields.

        Raises:
            ValueError: When schemes are mixed, https backends or S3 signing have no
                hostname, S3 fields are set without a bucket, or the S3 endpoint is missing
                or does not match the backends.

        Returns:
            The validated model.
        """
        schemes = {_URL_ADAPTER.validate_python(backend).scheme for backend in self.backends}
        if len(schemes) > 1:
            raise ValueError(f"All backends must share the same scheme, found: {sorted(schemes)}")
        if schemes == {"https"} and not self.backend_hostname:
            raise ValueError("backend_hostname is required for https backends")
        if (self.s3_credentials_encrypted or self.s3_endpoint) and not self.s3_bucket:
            raise ValueError("s3_credentials_encrypted and s3_endpoint require s3_bucket")
        if not self.backend_hostname and self.s3_bucket:
            raise ValueError("backend_hostname is required when s3_bucket is set")
        if not self.s3_endpoint and self.s3_bucket:
            raise ValueError("s3_endpoint is required when s3_bucket is set")
        if self.s3_endpoint and self.backend_hostname:
            self._check_s3_endpoint_matches_backends(self.s3_endpoint, self.backend_hostname)
        return self

    def _check_s3_endpoint_matches_backends(self, endpoint: str, backend_hostname: str) -> None:
        """Check every backend is a server of the S3 endpoint the provider signs requests for.

        The backends are the addresses of the S3 servers (for example several RadosGW
        instances), and ``backend_hostname`` is the host they all serve, which is signed. So
        the endpoint's host must be ``backend_hostname``, and every backend must use the
        endpoint's scheme and port.

        Args:
            endpoint: The validated S3 endpoint.
            backend_hostname: The backend hostname.

        Raises:
            ValueError: When the endpoint's host is not backend_hostname, or a backend uses
                another scheme or port than the endpoint.
        """
        url = urllib.parse.urlsplit(endpoint)
        if (url.hostname or "").lower() != backend_hostname.lower():
            raise ValueError(
                f"s3_endpoint host {url.hostname!r} does not match backend_hostname "
                f"{backend_hostname!r}"
            )
        port = _url_port(url)
        for backend in self.backends:
            backend_url = urllib.parse.urlsplit(backend)
            if backend_url.scheme != url.scheme or _url_port(backend_url) != port:
                raise ValueError(
                    f"backend {backend!r} does not match s3_endpoint {endpoint!r}: every "
                    f"backend must use the endpoint's scheme ({url.scheme}) and port ({port})"
                )


@pydantic_dataclass(frozen=True)
class CacheConfigRequirersData:
    """Validated requirer data for every cache-config relation.

    Attributes:
        requirers: The validated application data keyed by relation id.
        invalid_relation_ids: Relation ids whose application data failed validation.
            Their data is skipped so that one invalid relation does not block the rest.
    """

    requirers: dict[int, CacheConfigRequirerAppData]
    invalid_relation_ids: set[int]


def _validate_cache_backend(value: typing.Any) -> typing.Any:
    """Validate a cache backend URL, preserving the input representation.

    Pydantic's URL constraints do not express an explicit port requirement or an
    IP-literal host, so parse with AnyHttpUrl and enforce those rules here. The original
    value is returned so raw strings remain raw.
    """
    if value is None:
        return None
    try:
        url = _URL_ADAPTER.validate_python(value)
    except ValidationError as exc:
        raise ValueError(f"Invalid cache backend URL: {value!r}") from exc
    if url.port is None or not (0 < url.port <= 65535):
        raise ValueError(f"Invalid cache backend port: {url.port}")
    host = str(url.host).removeprefix("[").removesuffix("]")
    try:
        ipaddress.ip_address(host)
    except ValueError as exc:
        raise ValueError(f"Invalid cache backend host, expected an IP address: {host!r}") from exc
    return value


@pydantic_dataclass(frozen=True, config=ConfigDict(populate_by_name=True))
class CacheConfigProviderUnitData:
    """Provider unit databag schema.

    Attributes:
        cache_backend: The URL content-cache serves this relation on.
        cache_backend_host: The cache backend host without IPv6 brackets.
    """

    # Allow construction by field name as well as by the Juju databag alias.
    cache_backend: typing.Annotated[
        AnyHttpUrl,
        Field(alias=_CACHE_BACKEND_FIELD_NAME),
        AfterValidator(_validate_cache_backend),
    ] = dataclasses.field(metadata={"alias": _CACHE_BACKEND_FIELD_NAME})

    @property
    def cache_backend_host(self) -> str:
        """Return the cache backend host, with IPv6 brackets removed."""
        # The field validator already checks that the host is an IP address.
        host = str(self.cache_backend.host).removeprefix("[").removesuffix("]")
        return str(ipaddress.ip_address(host))


# Write-only schema for the provider unit databag. Reusing CacheConfigProviderUnitData
# here would pass an AnyHttpUrl object to _encode, so keep the URL as a plain string to
# preserve exactly the validated value the caller passed in.
@pydantic_dataclass(frozen=True, config=ConfigDict(populate_by_name=True))
class _CacheBackendUnitDatabag:
    """Provider unit databag write schema."""

    cache_backend: typing.Annotated[
        str | None,
        AfterValidator(_validate_cache_backend),
    ] = dataclasses.field(metadata={"alias": _CACHE_BACKEND_FIELD_NAME})


@pydantic_dataclass(frozen=True)
class CacheConfigProviderUnitsData:
    """Provider units databag.

    Attributes:
        cache_backends: The URL content-cache serves this relation on.
        cache_backend_hosts: The cache backend hosts without IPv6 brackets.
        cache_backend_ports: The unique cache backend ports.
    """

    cache_backends: list[CacheConfigProviderUnitData]

    @property
    def cache_backend_hosts(self) -> list[str]:
        """Return cache backend hosts without IPv6 brackets."""
        return [backend.cache_backend_host for backend in self.cache_backends]

    @property
    def cache_backend_ports(self) -> list[int]:
        """Return cache backend ports."""
        return sorted(
            {typing.cast(int, backend.cache_backend.port) for backend in self.cache_backends}
        )

    @model_validator(mode="after")
    def validate_cache_protocol(self) -> "CacheConfigProviderUnitsData":
        """Validate the cache backend protocols.

        Raises:
            ValueError: When cache backends use different protocols.

        Returns:
            The validated provider units data.
        """
        if not self.cache_backends:
            return self

        if len({backend.cache_backend.scheme for backend in self.cache_backends}) > 1:
            raise ValueError("Inconsistent cache backend protocols")
        return self


def parse_requirer_app_data(data: typing.Mapping[str, str]) -> CacheConfigRequirerAppData:
    """Decode and validate a requirer application databag.

    Args:
        data: Raw relation data keyed by ``CacheConfigRequirerAppData`` field names.

    Returns:
        The validated requirer application data.
    """
    return CacheConfigRequirerAppData(**{key: _decode(value) for key, value in data.items()})


class CacheConfigRequirer(Object):
    """cache-config interface requirer implementation.

    Attributes:
        charm: The charm instance using this library.
        relation_name: The relation endpoint name.
        relation: The relation instance for this endpoint, if present.
    """

    def __init__(
        self,
        charm: ops.CharmBase,
        relation_name: str = CACHE_CONFIG_RELATION_NAME,
    ) -> None:
        """Initialize the CacheConfigRequirer.

        Args:
            charm: The charm instance using this library.
            relation_name: The name of the relation endpoint.
        """
        super().__init__(charm, relation_name)
        self.charm = charm
        self.relation_name = relation_name

    @property
    def relation(self) -> ops.Relation | None:
        """The relation instance for this endpoint.

        The endpoint is expected to be declared with ``limit: 1``. Without it,
        :meth:`ops.Model.get_relation` raises :class:`ops.TooManyRelatedAppsError` when
        more than one application is related, which this library does not handle.
        """
        return self.charm.model.get_relation(self.relation_name)

    def publish_cache_config(
        self,
        *,
        backends: list[str],
        fail_timeout: str,
        healthcheck_interval: int,
        healthcheck_path: str,
        healthcheck_valid_status: list[int],
        healthcheck_ssl_verify: bool,
        proxy_cache_valid: list[str],
        backend_hostname: str | None = None,
        cache_inactive: str = _DEFAULT_CACHE_INACTIVE,
        cache_max_size: str = _DEFAULT_CACHE_MAX_SIZE,
        s3_bucket: str | None = None,
        s3_endpoint: str | None = None,
        s3_region: str | None = None,
        s3_credentials_encrypted: str | None = None,
    ) -> None:
        """Publish the cache configuration to the provider.

        Does nothing when the relation is absent or the unit is not the leader, since
        only the leader may write to the application databag.

        Args:
            backends: Backend URLs content-cache proxies to.
            fail_timeout: Time before a backend is considered unavailable after failure.
            healthcheck_interval: Time between two healthchecks, in milliseconds.
            healthcheck_path: The path checked on the backends.
            healthcheck_valid_status: HTTP status codes considered healthy.
            healthcheck_ssl_verify: Whether to verify backend TLS certificates.
            proxy_cache_valid: nginx cache validity rules.
            backend_hostname: SNI hostname for backend TLS verification.
            cache_inactive: Time after which an unaccessed cached item is evicted.
            cache_max_size: Maximum total disk space used by the cache.
            s3_bucket: Private S3 bucket the provider signs its backend requests for.
            s3_endpoint: The S3 endpoint URL, required with s3_bucket. Its host must be
                backend_hostname, and every backend must use its scheme and port.
            s3_region: Region used in the S3 signature.
            s3_credentials_encrypted: The bucket's credentials, encrypted with
                ``encrypt_s3_credentials``.

        Raises:
            CacheConfigRelationDataError: When the data fails validation, including an S3
                endpoint that does not match the backends, or cannot be written to the
                databag.
        """
        if not (relation := self.relation) or not self.charm.unit.is_leader():
            return

        try:
            app_data = CacheConfigRequirerAppData(
                backends=backends,
                fail_timeout=fail_timeout,
                healthcheck_interval=healthcheck_interval,
                healthcheck_path=healthcheck_path,
                healthcheck_valid_status=healthcheck_valid_status,
                healthcheck_ssl_verify=healthcheck_ssl_verify,
                proxy_cache_valid=proxy_cache_valid,
                backend_hostname=backend_hostname,
                cache_inactive=cache_inactive,
                cache_max_size=cache_max_size,
                s3_bucket=s3_bucket,
                s3_endpoint=s3_endpoint,
                s3_region=s3_region,
                s3_credentials_encrypted=s3_credentials_encrypted,
            )
            relation.save(app_data, self.charm.app, encoder=_encode)
        except (ValidationError, RelationDataTypeError) as exc:
            raise CacheConfigRelationDataError(
                f"Failed to publish cache-config requirer data: {exc}"
            ) from exc

    def get_s3_encryption_key(self) -> str | None:
        """Read the key the provider shared to encrypt S3 credentials.

        Returns:
            The Fernet key, or None when the provider has not shared it yet or it cannot be
            read.
        """
        if not (relation := self.relation) or not relation.app:
            return None
        secret_id = relation.data[relation.app].get(S3_ENCRYPTION_SECRET_FIELD_NAME)
        if not secret_id:
            return None
        try:
            content = self.charm.model.get_secret(id=secret_id).get_content(refresh=True)
        except (ops.SecretNotFoundError, ops.ModelError):
            logger.exception("Unable to read the S3 encryption key shared by the provider")
            return None
        return content.get(_S3_ENCRYPTION_KEY_SECRET_FIELD)

    def fetch_provider_units_data(self) -> CacheConfigProviderUnitsData:
        """Fetch the cache backend URLs published by the provider units.

        Invalid or unpublished provider units are skipped. This allows a unit to join,
        restart, or clear its cache-backend without breaking the whole relation. The
        remaining units must still publish consistent cache backend protocols.

        The URLs are returned parsed and normalized by pydantic, so the string form may
        differ from what the provider wrote: a trailing slash is added and default ports
        are dropped. Callers should use ``.scheme``, ``.host`` and ``.port`` rather than
        the string form.

        Returns:
            The cache backend URLs.

        Raises:
            InvalidCacheBackendsDataError: When the remaining provider units publish
                inconsistent cache backend protocols.
        """
        if not (relation := self.relation):
            return CacheConfigProviderUnitsData(cache_backends=[])

        cache_backends: list[CacheConfigProviderUnitData] = []
        for unit in relation.units:
            try:
                unit_data = relation.load(CacheConfigProviderUnitData, unit, decoder=_decode)
            except ValidationError as exc:
                logger.warning(
                    "Skipping invalid %s published by %s: %s",
                    _CACHE_BACKEND_FIELD_NAME,
                    unit.name,
                    exc,
                )
                continue
            cache_backends.append(unit_data)
        try:
            return CacheConfigProviderUnitsData(cache_backends=cache_backends)
        except ValidationError as exc:
            raise InvalidCacheBackendsDataError(f"Invalid cache backends data: {exc}") from exc


class CacheConfigProvider(Object):
    """cache-config interface provider implementation."""

    def __init__(
        self,
        charm: ops.CharmBase,
        relation_name: str = CACHE_CONFIG_RELATION_NAME,
    ) -> None:
        """Initialize the CacheConfigProvider.

        Args:
            charm: The charm instance using this library.
            relation_name: The name of the relation endpoint.
        """
        super().__init__(charm, relation_name)
        self.charm = charm
        self.relation_name = relation_name

    def get_requirers_data(self) -> CacheConfigRequirersData:
        """Read and validate every related requirer's app databag.

        Relations with no data published yet are omitted rather than errored, since that
        is the normal state before the remote charm has finished its own configuration.
        Relations whose data fails validation are skipped and their ids are reported in
        ``invalid_relation_ids``, so one invalid relation does not block the others.

        Returns:
            The validated requirer data and the ids of the relations with invalid data.
        """
        configurations: dict[int, CacheConfigRequirerAppData] = {}
        invalid_relation_ids: set[int] = set()
        for relation in self.charm.model.relations[self.relation_name]:
            relation_data = relation.data[relation.app]
            if not relation_data:
                continue
            try:
                configurations[relation.id] = relation.load(
                    CacheConfigRequirerAppData, relation.app, decoder=_decode
                )
            except ValidationError as exc:
                logger.warning(
                    "Skipping invalid cache-config data from relation %s: %s",
                    relation.id,
                    exc,
                )
                invalid_relation_ids.add(relation.id)
        return CacheConfigRequirersData(
            requirers=configurations,
            invalid_relation_ids=invalid_relation_ids,
        )

    def publish_cache_backend(self, relation_id: int, cache_backend_url: str) -> None:
        """Publish the resolved cache-backend URL to a relation's unit databag.

        The URL is validated against the same schema used when reading it back, so the
        provider cannot publish data it would later reject.

        Args:
            relation_id: The id of the relation to publish to.
            cache_backend_url: The URL this unit serves the relation's backend on.

        Raises:
            InvalidCacheBackendDataError: When the URL is not a valid cache backend.
        """
        relation = self.charm.model.get_relation(self.relation_name, relation_id)
        if relation is None:
            return
        try:
            unit_data = _CacheBackendUnitDatabag(cache_backend=cache_backend_url)
        except ValidationError as exc:
            raise InvalidCacheBackendDataError(
                f"Invalid cache-backend URL: {cache_backend_url!r}: {exc}"
            ) from exc
        if relation.data[self.charm.unit].get(_CACHE_BACKEND_FIELD_NAME) != cache_backend_url:
            relation.save(
                unit_data,
                self.charm.unit,
                encoder=_encode,
            )

    def clear_cache_backend(self, relation_id: int) -> None:
        """Clear the cache-backend value from a relation's unit databag.

        Args:
            relation_id: The id of the relation to clear cache-backend from.
        """
        relation = self.charm.model.get_relation(self.relation_name, relation_id)
        if relation is None:
            return
        if relation.data[self.charm.unit].get(_CACHE_BACKEND_FIELD_NAME):
            relation.save(
                _CacheBackendUnitDatabag(cache_backend=None),
                self.charm.unit,
                encoder=_encode,
            )

    @staticmethod
    def _s3_secret_label(relation_id: int) -> str:
        """Return the label of the secret holding a relation's S3 encryption key.

        Args:
            relation_id: The relation id.

        Returns:
            The secret label.
        """
        return f"s3-credentials-key-{relation_id}"

    def ensure_s3_encryption_secret(self, relation: ops.Relation) -> None:
        """Create the relation's S3 encryption key if needed, and share it with the requirer.

        The key is stored in an application-owned secret, readable by every unit of the
        provider and labelled with the relation id. When it is created, it is granted to the
        relation and its id is published as ``s3_encryption_secret``: labels are local to
        the charm, so the requirer needs the id to read it. This is the offering side sharing
        a secret with the consuming side, which Juju supports across models. Does nothing on
        non-leader units, since only the leader may write the application databag.

        Args:
            relation: The relation to share the key on.
        """
        if not self.charm.unit.is_leader():
            return
        label = self._s3_secret_label(relation.id)
        try:
            # The secret is created, granted and published in the same hook, so an existing
            # secret has already been shared.
            self.charm.model.get_secret(label=label)
            return
        except ops.SecretNotFoundError:
            pass
        secret = self.charm.app.add_secret(
            {_S3_ENCRYPTION_KEY_SECRET_FIELD: Fernet.generate_key().decode("ascii")},
            label=label,
            description=(
                f"Key to encrypt S3 credentials on {self.relation_name} relation {relation.id}"
            ),
        )
        secret.grant(relation)
        relation.data[self.charm.app][S3_ENCRYPTION_SECRET_FIELD_NAME] = (
            secret.id or secret.get_info().id
        )

    def remove_s3_encryption_secret(self, relation_id: int) -> None:
        """Delete the S3 encryption key of a removed relation. Does nothing on non-leaders.

        Args:
            relation_id: The id of the removed relation.
        """
        if not self.charm.unit.is_leader():
            return
        try:
            secret = self.charm.model.get_secret(label=self._s3_secret_label(relation_id))
            secret.remove_all_revisions()
        except (ops.SecretNotFoundError, ops.ModelError):
            logger.debug("No S3 encryption key to remove for relation %s", relation_id)

    def get_s3_encryption_key(self, relation_id: int) -> str | None:
        """Read a relation's S3 encryption key.

        Args:
            relation_id: The relation id.

        Returns:
            The Fernet key, or None when the leader has not created it yet.
        """
        try:
            secret = self.charm.model.get_secret(label=self._s3_secret_label(relation_id))
            content = secret.get_content(refresh=True)
        except (ops.SecretNotFoundError, ops.ModelError):
            return None
        return content.get(_S3_ENCRYPTION_KEY_SECRET_FIELD)

    def get_s3_credentials(
        self, relation_id: int, data: CacheConfigRequirerAppData
    ) -> tuple[str, str] | None:
        """Decrypt the S3 credentials a requirer sent on a relation.

        Args:
            relation_id: The relation id.
            data: The relation's validated requirer data, from ``get_requirers_data``.

        Raises:
            CacheConfigS3CredentialsError: When the credentials cannot be decrypted with the
                relation's key, are malformed, or were encrypted for another bucket than
                ``s3_bucket``.

        Returns:
            The (access key, secret key) tuple, or None when ``s3_bucket`` is not set, or the
            credentials or the key are not available yet.
        """
        if not data.s3_bucket or not data.s3_credentials_encrypted:
            return None
        if (key := self.get_s3_encryption_key(relation_id)) is None:
            return None
        bucket, access_key, secret_key = decrypt_s3_credentials(key, data.s3_credentials_encrypted)
        if bucket != data.s3_bucket:
            raise CacheConfigS3CredentialsError("S3 credentials were encrypted for another bucket")
        return access_key, secret_key
