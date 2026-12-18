# Copyright 2026 Canonical Ltd.
# See LICENSE file for licensing details.

"""nginx configuration for sites signing their backend requests with S3 SigV4.

Signing uses nginx-s3-gateway's awssig4.js (njs), vendored with the charm, through the
charm's own s3_sign.js glue module.
"""

import base64
import logging
import re
from pathlib import Path

import nginx

import secret_files
from errors import NginxFileError
from state import LocationConfig, S3Config

logger = logging.getLogger(__name__)

# njs files shipped with the charm: nginx-s3-gateway's awssig4.js and utils.js, and the
# charm's s3_sign.js. They are copied from NJS_SOURCE_DIR (in the charm) at install time.
NJS_SOURCE_DIR = "njs"
NJS_FILES = ("awssig4.js", "utils.js", "s3_sign.js")
NJS_MODULE = "modules/ngx_http_js_module.so"
# Per-site credentials are nginx include files named s3_<site>.conf in the secrets directory.
_CREDENTIALS_FILENAME_PATTERN = re.compile(r"s3_\d+\.conf")
# Response headers RadosGW adds that should not reach visitors.
HIDDEN_RESPONSE_HEADERS = ("x-amz-request-id", "x-amz-id-2", "x-rgw-object-type")
NOT_FOUND_LOCATION = "@s3_not_found"
BACKEND_ERROR_LOCATION = "@s3_backend_error"


def s3_sites(configuration: dict[int, tuple[int, LocationConfig]]) -> dict[str, S3Config]:
    """Return the S3 configuration of each S3 site, keyed by site identifier (its port).

    Args:
        configuration: The nginx locations configurations keyed by relation ID.

    Returns:
        The S3 configurations of the sites signing their backend requests.
    """
    return {
        str(port): config.s3 for port, config in configuration.values() if config.s3 is not None
    }


def credentials_filename(site: str) -> str:
    """Return the name of the nginx include file holding a site's S3 credentials.

    Args:
        site: The site identifier (its port).

    Returns:
        The file name, relative to the nginx secrets directory.
    """
    return f"s3_{site}.conf"


def credentials_include_content(s3_config: S3Config) -> str:
    """Return the content of a site's S3 credentials include file.

    The keys are base64-encoded, so no value can break out of the nginx string literals;
    s3_sign.js decodes them.

    Args:
        s3_config: The site's S3 configuration.

    Returns:
        The nginx directives setting $s3_access_key and $s3_secret_key.
    """
    access_key = base64.b64encode(s3_config.access_key.encode()).decode("ascii")
    secret_key = base64.b64encode(s3_config.secret_key.get_secret_value().encode()).decode("ascii")
    return f'set $s3_access_key "{access_key}";\nset $s3_secret_key "{secret_key}";\n'


def write_credentials(directory: Path, site: str, s3_config: S3Config, nginx_user: str) -> None:
    """Write a site's S3 credentials include file.

    Only the nginx master process (root) reads it, when loading the configuration, so it is
    readable by root only.

    Args:
        directory: The nginx secrets directory.
        site: The site identifier (its port).
        s3_config: The site's S3 configuration.
        nginx_user: The user nginx workers run as, owning group of the secrets directory.

    Raises:
        NginxFileError: File operation errors while writing the credentials file.
    """
    try:
        secret_files.write_secret_file(
            directory,
            credentials_filename(site),
            credentials_include_content(s3_config),
            nginx_user,
            mode=0o600,
        )
    except (PermissionError, OSError, IOError) as err:
        logger.exception("Failed to write S3 credentials file for site %s", site)
        raise NginxFileError(f"Failed to write S3 credentials file for site {site}") from err


def sync_credentials(
    directory: Path, configuration: dict[int, tuple[int, LocationConfig]], nginx_user: str
) -> None:
    """Write the credentials file of every S3 site and delete those of other sites.

    Stale files can be deleted before the reload, unlike the client IP salt Lua module: nginx
    only reads included files when loading a configuration, and the configuration files on
    disk no longer reference them.

    Args:
        directory: The nginx secrets directory.
        configuration: The nginx locations configurations keyed by relation ID.
        nginx_user: The user nginx workers run as, owning group of the secrets directory.
    """
    sites = s3_sites(configuration)
    for site, s3_config in sites.items():
        write_credentials(directory, site, s3_config, nginx_user)
    if not directory.exists():
        return
    expected = {credentials_filename(site) for site in sites}
    for path in directory.iterdir():
        if _CREDENTIALS_FILENAME_PATTERN.fullmatch(path.name) and path.name not in expected:
            path.unlink(missing_ok=True)


def http_directives(njs_path: Path) -> tuple[nginx.Key, ...]:
    """Create the http-level directives loading the signing code.

    $s3_auth is only evaluated when nginx builds a request to a backend, so cache hits are
    never signed. Evaluating it also sets $s3_date and $s3_payload_hash, so the three signed
    headers always come from the same timestamp.

    Args:
        njs_path: The directory holding the njs files.

    Returns:
        The directives, to be placed in the http block.
    """
    return (
        nginx.Key("js_path", f"{njs_path}/"),
        nginx.Key("js_import", "s3_sign from s3_sign.js"),
        nginx.Key("js_set", "$s3_uri s3_sign.uri"),
        nginx.Key("js_set", "$s3_auth s3_sign.auth"),
        nginx.Key("js_var", "$s3_date"),
        nginx.Key("js_var", "$s3_payload_hash"),
    )


def signing_directives(
    s3_config: S3Config,
    scheme: str,
    upstream: str,
    credentials_path: Path,
    backend_hostname: str,
) -> list["nginx.Key | nginx.LimitExcept"]:
    """Create the location directives that sign backend requests.

    Bucket, region and hostname are validated (letters, digits and a few safe punctuation
    characters only), so they can be embedded in nginx string literals.

    Args:
        s3_config: The site's S3 configuration.
        scheme: The backend scheme.
        upstream: The upstream name for the backends.
        credentials_path: The site's credentials include file.
        backend_hostname: The hostname sent as Host header and signed.

    Returns:
        The directives, to be placed in the site's location block.
    """
    directives: list[nginx.Key | nginx.LimitExcept] = [
        # Uploads, deletions and other methods are never signed.
        nginx.LimitExcept("GET HEAD", nginx.Key("deny", "all")),
        nginx.Key("set", f'$s3_bucket "{s3_config.bucket}"'),
        nginx.Key("set", f'$s3_region "{s3_config.region}"'),
        nginx.Key("set", f'$s3_host "{backend_hostname}"'),
        nginx.Key("include", str(credentials_path)),
        # $s3_uri is "/<bucket><encoded path>" without the visitor's query string, exactly
        # as signed.
        nginx.Key("proxy_pass", f"{scheme}://{upstream}$s3_uri"),
        nginx.Key("proxy_set_header", "Authorization $s3_auth"),
        nginx.Key("proxy_set_header", "x-amz-date $s3_date"),
        nginx.Key("proxy_set_header", "x-amz-content-sha256 $s3_payload_hash"),
        # Visitors adding query strings must not be able to fragment the cache or skip it.
        nginx.Key("proxy_cache_key", "$s3_uri"),
        # Replace the backend's error bodies, which name the bucket, with nginx's own.
        nginx.Key("proxy_intercept_errors", "on"),
        nginx.Key("error_page", f"403 404 {NOT_FOUND_LOCATION}"),
        nginx.Key("error_page", f"500 502 503 504 {BACKEND_ERROR_LOCATION}"),
    ]
    directives.extend(nginx.Key("proxy_hide_header", header) for header in HIDDEN_RESPONSE_HEADERS)
    return directives


def server_locations() -> tuple[nginx.Location, ...]:
    """Create the extra server-level locations of an S3 site.

    Paths ending in "/" have no object name and would turn into a bucket listing, which is
    not supported, so they are answered with 404 without contacting the backend.

    Returns:
        The locations, to be placed in the site's server block.
    """
    return (
        nginx.Location("~ /$", nginx.Key("return", "404")),
        nginx.Location(NOT_FOUND_LOCATION, nginx.Key("return", "404")),
        nginx.Location(BACKEND_ERROR_LOCATION, nginx.Key("return", "502")),
    )
