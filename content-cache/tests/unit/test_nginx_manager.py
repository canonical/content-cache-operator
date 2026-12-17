# Copyright 2025 Canonical Ltd.
# See LICENSE file for licensing details.

"""Unit test for nginx_manager module."""

import base64
from unittest.mock import MagicMock

import nginx
import pytest
import requests

import ca_certs
import nginx_manager
import nginx_s3
from errors import NginxFileError
from state import LocationConfig, S3Config
from tests.unit.conftest import SAMPLE_INTEGRATION_DATA

SAMPLE_HTTPS_EXTRA = {
    "backend_hostname": "test.example.com",
}


def test_is_installed_true_when_nginx_binary_exists(monkeypatch, tmp_path):
    """
    arrange: Point NGINX_BIN at a file that exists.
    act: Call is_installed.
    assert: Returns True.
    """
    existing = tmp_path / "nginx"
    existing.touch()
    monkeypatch.setattr(nginx_manager, "NGINX_BIN", str(existing))

    assert nginx_manager.is_installed() is True


def test_is_installed_false_when_nginx_binary_missing(monkeypatch, tmp_path):
    """
    arrange: Point NGINX_BIN at a path that does not exist.
    act: Call is_installed.
    assert: Returns False.
    """
    monkeypatch.setattr(nginx_manager, "NGINX_BIN", str(tmp_path / "missing-nginx"))

    assert nginx_manager.is_installed() is False


def test_reset_files_with_missing_dir(patch_nginx_manager: None):
    """
    arrange: The nginx sites config dir are missing.
    act: Reset the sites config files.
    assert: The directories exists with the right permissions.
    """
    mock_instance_name = "mock-test_0"

    nginx_manager.NGINX_SITES_ENABLED_PATH.unlink(missing_ok=True)
    nginx_manager.NGINX_SITES_AVAILABLE_PATH.unlink(missing_ok=True)

    nginx_manager._reset_nginx_files(mock_instance_name)

    assert nginx_manager.NGINX_SITES_ENABLED_PATH.exists()
    assert nginx_manager.NGINX_SITES_AVAILABLE_PATH.exists()
    assert nginx_manager.NGINX_SITES_ENABLED_PATH.stat().st_mode == 0o40755
    assert nginx_manager.NGINX_SITES_AVAILABLE_PATH.stat().st_mode == 0o40755
    # Not checking for owner, as the test is not necessary run as same user as juju charm (root).


def test_reset_files_with_existing_files(patch_nginx_manager: None):
    """
    arrange: There are existing files in nginx sites config dir.
    act: Reset the sites config files.
    assert: The directories are empty.
    """
    mock_instance_name = "mock-test_0"
    nginx_manager._reset_nginx_files(mock_instance_name)
    enable_path = nginx_manager._get_sites_enabled_path("unit-test")
    available_path = nginx_manager._get_sites_available_path("unit-test")
    enable_path.touch()
    available_path.touch()
    assert enable_path.exists(), "Test setup failure"
    assert available_path.exists(), "Test setup failure"

    nginx_manager._reset_nginx_files(mock_instance_name)

    assert not enable_path.exists()
    assert not available_path.exists()
    assert not tuple(nginx_manager.NGINX_SITES_AVAILABLE_PATH.iterdir())
    assert not tuple(nginx_manager.NGINX_SITES_ENABLED_PATH.iterdir())


def test_initialize_reloads_already_running_nginx(monkeypatch, patch_nginx_manager: None):
    """
    arrange: nginx already active, e.g. auto-started by the apt install with its stock,
        port-80-listening default site.
    act: Call initialize.
    assert: nginx is reloaded (not merely "started", which would be a no-op and leave the
        stale, already-loaded default site config still bound to port 80). Reload is used
        instead of a full restart so applying the reset configuration doesn't interrupt any
        connections nginx may already be serving.
    """
    commands_run = []

    def _record_command(cmd):
        """Record the command that was run and report success.

        Args:
            cmd: The command that would have been executed.

        Returns:
            A tuple mimicking a successful execute_command call.
        """
        commands_run.append(cmd)
        return 0, "", ""

    monkeypatch.setattr("nginx_manager.execute_command", MagicMock(side_effect=_record_command))
    monkeypatch.setattr("nginx_manager._systemctl_status_check", MagicMock(return_value=True))

    nginx_manager.initialize("mock-test_0")

    assert ["sudo", "systemctl", "reload", "nginx"] in commands_run
    assert ["sudo", "systemctl", "start", "nginx"] not in commands_run
    assert ["sudo", "systemctl", "restart", "nginx"] not in commands_run


def test_initialize_starts_nginx_when_not_already_running(monkeypatch, patch_nginx_manager: None):
    """
    arrange: nginx not currently running.
    act: Call initialize.
    assert: nginx is started, since there is no already-running process whose stale
        in-memory configuration would otherwise need to be replaced via a reload.
    """
    commands_run = []

    def _record_command(cmd):
        """Record the command that was run and report success.

        Args:
            cmd: The command that would have been executed.

        Returns:
            A tuple mimicking a successful execute_command call.
        """
        commands_run.append(cmd)
        return 0, "", ""

    monkeypatch.setattr("nginx_manager.execute_command", MagicMock(side_effect=_record_command))
    monkeypatch.setattr("nginx_manager._systemctl_status_check", MagicMock(return_value=False))

    nginx_manager.initialize("mock-test_0")

    assert ["sudo", "systemctl", "start", "nginx"] in commands_run
    assert ["sudo", "systemctl", "reload", "nginx"] not in commands_run


def test_initialize_declares_logged_client_address_before_any_backend(
    monkeypatch, patch_nginx_manager: None
):
    """
    arrange: No backend/location has been configured yet, i.e. no server block exists
        to "set" $logged_client_address.
    act: Call initialize.
    assert: The HTTP-level config still declares $logged_client_address (defaulting to
        $remote_addr) via a "map" directive, so nginx does not reject the log_format
        directives referencing it with an "unknown ... variable" error.
    """
    monkeypatch.setattr("nginx_manager.execute_command", MagicMock(return_value=(0, "", "")))
    monkeypatch.setattr("nginx_manager._systemctl_status_check", MagicMock(return_value=True))

    nginx_manager.initialize("mock-test_0")

    config_content = nginx_manager._get_http_config_path("cache_log_format").read_text()
    assert "map $remote_addr $logged_client_address" in config_content
    assert "default $remote_addr;" in config_content


def test_initialize_binds_status_page_regardless_of_relations(
    monkeypatch, patch_nginx_manager: None
):
    """
    arrange: No cache-config relation exists yet, and no CA bundle file exists yet (fresh
        unit, before _rebuild_ca_bundle runs).
    act: Call initialize.
    assert: The status page is bound on its dedicated port, so nginx never falls back to
        serving the stock default site (which listens on port 80) while waiting for a
        relation. The CA bundle is also created before the status page/healthcheck config
        (which references its path via lua_ssl_trusted_certificate) is written, so nginx
        does not fail to load due to a missing certificate file.
    """
    assert not ca_certs.CA_BUNDLE_PATH.exists(), "Test setup failure"
    monkeypatch.setattr("nginx_manager.execute_command", MagicMock(return_value=(0, "", "")))
    monkeypatch.setattr("nginx_manager._systemctl_status_check", MagicMock(return_value=False))

    nginx_manager.initialize("mock-test_0")

    status_page_config_file_content = nginx_manager._get_sites_available_path(
        "nginx_status"
    ).read_text()
    assert f"listen 127.0.0.1:{nginx_manager.NGINX_STATUS_PORT}" in status_page_config_file_content
    enabled_status_page_path = nginx_manager._get_sites_enabled_path("nginx_status")
    assert enabled_status_page_path.exists()
    assert ca_certs.CA_BUNDLE_PATH.exists()


def test_update_config_with_valid_config(monkeypatch, patch_nginx_manager: None):
    """
    arrange: Valid URL-format configuration data.
    act: Create configuration files from the data.
    assert: The files are created with host:port backends and correct scheme.
    """
    mock_instance_name = "mock-test_0"
    monkeypatch.setattr("nginx_manager.execute_command", MagicMock(return_value=(0, "", "")))
    mock_status_check = MagicMock()
    mock_status_check.return_value = True
    monkeypatch.setattr("nginx_manager._systemctl_status_check", mock_status_check)
    port = 8080
    sample_data = {
        1: (
            port,
            LocationConfig.from_integration_data(
                {
                    **SAMPLE_INTEGRATION_DATA,
                    **SAMPLE_HTTPS_EXTRA,
                    "backends": '["https://10.10.10.1:443", "https://10.10.10.2:443"]',
                }
            ),
        )
    }

    nginx_manager.update_and_load_config(sample_data, mock_instance_name)

    config_file_content = nginx_manager._get_sites_enabled_path(str(port)).read_text()

    assert "server 10.10.10.1:443" in config_file_content
    assert "fail_timeout=30s" in config_file_content
    assert "server 10.10.10.2:443" in config_file_content
    assert f"listen {port}" in config_file_content
    assert f"listen [::]:{port}" in config_file_content
    assert "proxy_ssl_server_name on" in config_file_content
    # Logs are keyed by "<port>-<hostname>" when a backend hostname is configured, so
    # operators can filter logs/dashboards by the actual website being cached, while the
    # port prefix keeps filenames unique.
    assert f"{mock_instance_name}/{port}-test.example.com.access.log" in config_file_content
    assert f"{mock_instance_name}/{port}-test.example.com.cache.log" in config_file_content
    assert f"{mock_instance_name}/{port}-test.example.com.error.log" in config_file_content

    healthchecks_config_file_content = nginx_manager.NGINX_HEALTHCHECKS_CONF_PATH.read_text()
    assert "GET /" in healthchecks_config_file_content
    assert (
        "port" not in healthchecks_config_file_content
    )  # per-peer ports used from upstream block
    assert "interval = 2000" in healthchecks_config_file_content
    assert "ssl_verify = false" in healthchecks_config_file_content
    assert (
        f"lua_ssl_trusted_certificate {ca_certs.CA_BUNDLE_PATH}"
        in healthchecks_config_file_content
    )
    assert "lua_ssl_verify_depth" in healthchecks_config_file_content

    status_page_config_file_content = nginx_manager._get_sites_available_path(
        "nginx_status"
    ).read_text()
    assert f"listen 127.0.0.1:{nginx_manager.NGINX_STATUS_PORT}" in status_page_config_file_content


def test_update_config_without_backend_hostname_falls_back_to_port_for_logs(
    monkeypatch, patch_nginx_manager: None
):
    """
    arrange: Valid HTTP configuration data without a backend hostname configured.
    act: Create configuration files from the data.
    assert: Log file paths fall back to the port-based identifier.
    """
    mock_instance_name = "mock-test_0"
    monkeypatch.setattr("nginx_manager.execute_command", MagicMock(return_value=(0, "", "")))
    mock_status_check = MagicMock()
    mock_status_check.return_value = True
    monkeypatch.setattr("nginx_manager._systemctl_status_check", mock_status_check)
    port = 80
    sample_data = {1: (port, LocationConfig.from_integration_data(SAMPLE_INTEGRATION_DATA))}

    nginx_manager.update_and_load_config(sample_data, mock_instance_name)

    config_file_content = nginx_manager._get_sites_enabled_path(str(port)).read_text()

    assert f"{mock_instance_name}/{port}.access.log" in config_file_content
    assert f"{mock_instance_name}/{port}.cache.log" in config_file_content
    assert f"{mock_instance_name}/{port}.error.log" in config_file_content


def test_build_log_name_without_backend_hostname_returns_port():
    """
    arrange: No backend hostname configured.
    act: Build the log name.
    assert: The log name is just the port.
    """
    assert nginx_manager._build_log_name(8080, "") == "8080"


def test_build_log_name_with_backend_hostname_combines_port_and_hostname():
    """
    arrange: A short backend hostname configured.
    act: Build the log name.
    assert: The log name is "<port>-<hostname>".
    """
    assert nginx_manager._build_log_name(8080, "example.com") == "8080-example.com"


def test_build_log_name_truncates_long_hostname_to_fit_filename_limit():
    """
    arrange: A backend hostname long enough that "<port>-<hostname>.access.log" would exceed
        the filesystem filename length limit.
    act: Build the log name.
    assert: The hostname portion is truncated so the combined name, plus the longest log
        suffix, stays within the filename length limit; the port prefix is preserved intact.
    """
    port = 8080
    long_hostname = "a" * 250
    log_name = nginx_manager._build_log_name(port, long_hostname)

    assert log_name.startswith(f"{port}-")
    assert (
        len(log_name) + nginx_manager._LONGEST_LOG_FILENAME_SUFFIX_LENGTH
        <= nginx_manager.NGINX_LOG_FILENAME_MAX_LENGTH
    )


def test_get_upstream_config_keys_http(patch_nginx_manager: None):
    """
    arrange: A LocationConfig with http backends on port 80.
    act: Call _get_upstream_config_keys.
    assert: Keys contain host:port entries with fail_timeout.
    """
    config = LocationConfig.from_integration_data(SAMPLE_INTEGRATION_DATA)
    keys = nginx_manager._get_upstream_config_keys(config)

    key_strings = [k.as_strings for k in keys]
    assert any("10.10.1.1:80" in s for s in key_strings)
    assert any("10.10.2.2:80" in s for s in key_strings)
    assert any("fail_timeout=30s" in s for s in key_strings)


def test_get_upstream_config_keys_https(patch_nginx_manager: None):
    """
    arrange: A LocationConfig with https backends on port 443.
    act: Call _get_upstream_config_keys.
    assert: Keys contain host:port entries.
    """
    data = {
        **SAMPLE_INTEGRATION_DATA,
        **SAMPLE_HTTPS_EXTRA,
        "backends": '["https://10.10.1.1:443"]',
    }
    config = LocationConfig.from_integration_data(data)
    keys = nginx_manager._get_upstream_config_keys(config)

    key_strings = [k.as_strings for k in keys]
    assert any("10.10.1.1:443" in s for s in key_strings)


def test_get_location_config_keys_http(patch_nginx_manager: None):
    """
    arrange: A LocationConfig with http backends.
    act: Call _get_location_config_keys.
    assert: proxy_pass uses http scheme.
    """
    config = LocationConfig.from_integration_data(SAMPLE_INTEGRATION_DATA)
    upstream = "test-upstream"
    keys = nginx_manager._get_location_config_keys(config, upstream)

    key_strings = [k.as_strings for k in keys]
    assert any(f"http://{upstream}/" in s for s in key_strings)


def test_get_location_config_keys_https(patch_nginx_manager: None):
    """
    arrange: A LocationConfig with https backends.
    act: Call _get_location_config_keys.
    assert: proxy_pass uses https scheme.
    """
    data = {
        **SAMPLE_INTEGRATION_DATA,
        **SAMPLE_HTTPS_EXTRA,
        "backends": '["https://10.10.1.1:443"]',
    }
    config = LocationConfig.from_integration_data(data)
    upstream = "test-upstream"
    keys = nginx_manager._get_location_config_keys(config, upstream)

    key_strings = [k.as_strings for k in keys]
    assert any(f"https://{upstream}/" in s for s in key_strings)


def test_healthcheck_worker_uses_per_peer_ports(patch_nginx_manager: None):
    """
    arrange: A LocationConfig with backends on different ports.
    act: Call _get_upstream_healthchecks_worker.
    assert: The generated lua script has no global port override, so each peer
            uses its own port from the upstream server entry.
    """
    data = {
        **SAMPLE_INTEGRATION_DATA,
        "backends": '["http://10.10.1.1:8080", "http://10.10.2.2:9090"]',
    }
    config = LocationConfig.from_integration_data(data)
    upstream = "test-upstream"

    script = nginx_manager._get_upstream_healthchecks_worker(upstream, config)

    assert "port =" not in script, "global port override must be absent for per-peer healthchecks"


def test_healthcheck_worker_without_backend_hostname_omits_host_header(
    patch_nginx_manager: None,
):
    """
    arrange: A LocationConfig without backend_hostname set.
    act: Call _get_upstream_healthchecks_worker.
    assert: The generated http_req has no Host header and no SNI host option,
            preserving prior behaviour for backends with no configured hostname.
    """
    config = LocationConfig.from_integration_data(SAMPLE_INTEGRATION_DATA)
    upstream = "test-upstream"

    script = nginx_manager._get_upstream_healthchecks_worker(upstream, config)

    assert "Host:" not in script
    assert "host =" not in script


def test_healthcheck_worker_with_backend_hostname_adds_host_header(
    patch_nginx_manager: None,
):
    """
    arrange: A LocationConfig with backend_hostname set for an http backend.
    act: Call _get_upstream_healthchecks_worker.
    assert: The generated http_req includes a Host header matching backend_hostname,
            so the healthcheck request can pass Host-header-based network ACLs.
    """
    data = {
        **SAMPLE_INTEGRATION_DATA,
        "backend_hostname": "origin.example.com",
    }
    config = LocationConfig.from_integration_data(data)
    upstream = "test-upstream"

    script = nginx_manager._get_upstream_healthchecks_worker(upstream, config)

    assert r"Host: origin.example.com\r\n" in script


def test_healthcheck_worker_https_with_backend_hostname_adds_sni_host_option(
    patch_nginx_manager: None,
):
    """
    arrange: A LocationConfig with https backends and backend_hostname set.
    act: Call _get_upstream_healthchecks_worker.
    assert: The generated lua script sets the "host" option (used for SNI/SSL
            handshake hostname), in addition to the Host header.
    """
    data = {
        **SAMPLE_INTEGRATION_DATA,
        **SAMPLE_HTTPS_EXTRA,
        "backends": '["https://10.10.1.1:443"]',
    }
    config = LocationConfig.from_integration_data(data)
    upstream = "test-upstream"

    script = nginx_manager._get_upstream_healthchecks_worker(upstream, config)

    assert 'host = "test.example.com"' in script
    assert r"Host: test.example.com\r\n" in script


def test_healthcheck_worker_upstream_entries_carry_ports(patch_nginx_manager: None):
    """
    arrange: A LocationConfig with backends on different ports.
    act: Call _get_upstream_config_keys.
    assert: Each server entry carries its own host:port so the healthcheck
            library can use the correct port per peer.
    """
    data = {
        **SAMPLE_INTEGRATION_DATA,
        "backends": '["http://10.10.1.1:8080", "http://10.10.2.2:9090"]',
    }
    config = LocationConfig.from_integration_data(data)

    keys = nginx_manager._get_upstream_config_keys(config)

    key_strings = [k.as_strings for k in keys]
    assert any("10.10.1.1:8080" in s for s in key_strings)
    assert any("10.10.2.2:9090" in s for s in key_strings)


def test_get_location_config_keys_https_with_backend_hostname_adds_ssl_directives(
    patch_nginx_manager: None,
):
    """
    arrange: A LocationConfig with https backends and backend_hostname set.
    act: Call _get_location_config_keys.
    assert: proxy_ssl directives using the system CA bundle are added.
    """
    data = {
        **SAMPLE_INTEGRATION_DATA,
        **SAMPLE_HTTPS_EXTRA,
        "backends": '["https://10.10.1.1:443"]',
        "healthcheck_ssl_verify": "true",
    }
    config = LocationConfig.from_integration_data(data)

    keys = nginx_manager._get_location_config_keys(config, "test-upstream")

    key_strings = [k.as_strings for k in keys]
    assert any("proxy_set_header" in s and "Host test.example.com" in s for s in key_strings)
    assert any("proxy_ssl_name" in s and "test.example.com" in s for s in key_strings)
    assert any("proxy_ssl_server_name" in s and "on" in s for s in key_strings)
    assert any("proxy_ssl_verify" in s and "on" in s for s in key_strings)
    assert any("proxy_ssl_verify_depth" in s and "10" in s for s in key_strings)
    assert any(
        "proxy_ssl_trusted_certificate" in s and str(ca_certs.CA_BUNDLE_PATH) in s
        for s in key_strings
    )
    assert any("proxy_pass" in s and "https" in s for s in key_strings)


def test_get_location_config_keys_https_without_hostname_has_no_ssl_directives(
    patch_nginx_manager: None,
):
    """
    arrange: A LocationConfig with https backends but no backend_hostname.
    act: Attempt to build the config (validator should block it).
    assert: IntegrationDataError raised because backend_hostname is required for HTTPS.
    """
    from errors import IntegrationDataError

    data = {
        **SAMPLE_INTEGRATION_DATA,
        "backends": '["https://10.10.1.1:443"]',
        # No backend_hostname set
    }
    with pytest.raises(IntegrationDataError, match="backend_hostname is required"):
        LocationConfig.from_integration_data(data)


def test_get_location_config_keys_https_uses_combined_ca_bundle(
    patch_nginx_manager: None,
):
    """
    arrange: A LocationConfig with https backends and backend_hostname set.
    act: Call _get_location_config_keys.
    assert: proxy_ssl_trusted_certificate points to the combined CA bundle.
    """
    data = {
        **SAMPLE_INTEGRATION_DATA,
        **SAMPLE_HTTPS_EXTRA,
        "backends": '["https://10.10.1.1:443"]',
    }
    config = LocationConfig.from_integration_data(data)

    keys = nginx_manager._get_location_config_keys(config, "upstream")

    key_strings = [k.as_strings for k in keys]
    assert any("proxy_set_header" in s and "Host test.example.com" in s for s in key_strings)
    assert any("proxy_ssl_name" in s and "test.example.com" in s for s in key_strings)
    assert any("proxy_ssl_server_name" in s and "on" in s for s in key_strings)
    assert any("proxy_ssl_verify" in s and "on" in s for s in key_strings)
    assert any("proxy_ssl_verify_depth" in s and "10" in s for s in key_strings)
    assert any(
        "proxy_ssl_trusted_certificate" in s and str(ca_certs.CA_BUNDLE_PATH) in s
        for s in key_strings
    )


def test_get_location_config_keys_http_has_no_ssl_directives(patch_nginx_manager: None):
    """
    arrange: A LocationConfig with http backends.
    act: Call _get_location_config_keys.
    assert: No proxy_ssl directives added for http backends.
    """
    config = LocationConfig.from_integration_data(SAMPLE_INTEGRATION_DATA)

    keys = nginx_manager._get_location_config_keys(config, "upstream")

    key_strings = [k.as_strings for k in keys]
    assert not any("proxy_ssl" in s for s in key_strings)


def test_health_check(monkeypatch, patch_nginx_manager: None):
    """
    arrange: Patch the requests.get to return successful health check.
    act: Perform health check.
    assert: The health check returns true.
    """
    monkeypatch.setattr("nginx_manager.requests.get", MagicMock())
    assert nginx_manager.health_check()


def test_health_check_failure(monkeypatch, patch_nginx_manager: None):
    """
    arrange: Patch the requests.get to raise error.
    act: Perform health check.
    assert: The health check returns false.
    """
    monkeypatch.setattr(
        "nginx_manager.requests.get",
        MagicMock(side_effect=requests.exceptions.HTTPError("Mock error")),
    )
    assert not nginx_manager.health_check()


def test_file_errors(monkeypatch, patch_nginx_manager: None):
    """
    arrange: Patch nginx.dumpf to raise file errors.
    act: Run _create_and_enable_config.
    assert: NginxFileError raised.
    """
    monkeypatch.setattr("nginx_manager.nginx.dumpf", MagicMock(side_effect=OSError("Mock error")))

    with pytest.raises(NginxFileError):
        nginx_manager._store_and_enable_site_config("mock-host", {})

    monkeypatch.setattr(
        "nginx_manager.nginx.dumpf", MagicMock(side_effect=PermissionError("Mock error"))
    )

    with pytest.raises(NginxFileError):
        nginx_manager._store_and_enable_site_config("mock-host", {})


def test_update_config_with_cache_cert_adds_ssl_directives(
    monkeypatch, patch_nginx_manager: None, tmp_path
):
    """
    arrange: Valid config and a frontend_cert_path pointing to a PEM file.
    act: Call update_and_load_config with frontend_cert_path set.
    assert: The nginx site config contains ssl listen, ssl_certificate, ssl_certificate_key.
    """
    mock_instance_name = "mock-test_0"
    monkeypatch.setattr("nginx_manager.execute_command", MagicMock(return_value=(0, "", "")))
    monkeypatch.setattr("nginx_manager._systemctl_status_check", MagicMock(return_value=True))
    cert_file = tmp_path / "cache.pem"
    cert_file.write_text("cert-content")
    port = 8080
    sample_data = {
        1: (
            port,
            LocationConfig.from_integration_data(
                {**SAMPLE_INTEGRATION_DATA, "backends": '["http://10.10.10.1:80"]'}
            ),
        )
    }

    nginx_manager.update_and_load_config(
        sample_data, mock_instance_name, frontend_cert_path=cert_file
    )

    config_content = nginx_manager._get_sites_enabled_path(str(port)).read_text()
    assert f"listen {port} ssl" in config_content
    assert f"listen [::]:{port} ssl" in config_content
    assert f"ssl_certificate {cert_file}" in config_content
    assert f"ssl_certificate_key {cert_file}" in config_content


def test_update_config_without_cache_cert_no_ssl_directives(
    monkeypatch, patch_nginx_manager: None
):
    """
    arrange: Valid config, no cache_cert_path.
    act: Call update_and_load_config without cache_cert_path.
    assert: The nginx site config does not contain ssl directives.
    """
    mock_instance_name = "mock-test_0"
    monkeypatch.setattr("nginx_manager.execute_command", MagicMock(return_value=(0, "", "")))
    monkeypatch.setattr("nginx_manager._systemctl_status_check", MagicMock(return_value=True))
    port = 8080
    sample_data = {
        1: (
            port,
            LocationConfig.from_integration_data(
                {**SAMPLE_INTEGRATION_DATA, "backends": '["http://10.10.10.1:80"]'}
            ),
        )
    }

    nginx_manager.update_and_load_config(sample_data, mock_instance_name)

    config_content = nginx_manager._get_sites_enabled_path(str(port)).read_text()
    assert "ssl" not in config_content


def test_proxy_cache_path_includes_inactive(monkeypatch, patch_nginx_manager: None):
    """
    arrange: Configuration with cache_inactive set.
    act: Generate nginx site config.
    assert: proxy_cache_path directive contains inactive= parameter.
    """
    mock_instance_name = "mock-test_0"
    monkeypatch.setattr("nginx_manager.execute_command", MagicMock(return_value=(0, "", "")))
    monkeypatch.setattr("nginx_manager._systemctl_status_check", MagicMock(return_value=True))
    port = 8080
    sample_data = {
        1: (
            port,
            LocationConfig.from_integration_data(
                {
                    **SAMPLE_INTEGRATION_DATA,
                    "backends": '["http://10.10.10.1:80"]',
                    "cache_inactive": "1h",
                }
            ),
        )
    }

    nginx_manager.update_and_load_config(sample_data, mock_instance_name)

    config_content = nginx_manager._get_sites_enabled_path(str(port)).read_text()
    assert "inactive=1h" in config_content


def test_proxy_cache_path_includes_max_size(monkeypatch, patch_nginx_manager: None):
    """
    arrange: Configuration with cache_max_size set.
    act: Generate nginx site config.
    assert: proxy_cache_path directive contains max_size= parameter.
    """
    mock_instance_name = "mock-test_0"
    monkeypatch.setattr("nginx_manager.execute_command", MagicMock(return_value=(0, "", "")))
    monkeypatch.setattr("nginx_manager._systemctl_status_check", MagicMock(return_value=True))
    port = 8080
    sample_data = {
        1: (
            port,
            LocationConfig.from_integration_data(
                {
                    **SAMPLE_INTEGRATION_DATA,
                    "backends": '["http://10.10.10.1:80"]',
                    "cache_max_size": "2g",
                }
            ),
        )
    }

    nginx_manager.update_and_load_config(sample_data, mock_instance_name)

    config_content = nginx_manager._get_sites_enabled_path(str(port)).read_text()
    assert "max_size=2g" in config_content


def test_proxy_cache_path_no_max_size_when_empty(monkeypatch, patch_nginx_manager: None):
    """
    arrange: Configuration with empty cache_max_size.
    act: Generate nginx site config.
    assert: proxy_cache_path directive does not contain max_size= parameter.
    """
    mock_instance_name = "mock-test_0"
    monkeypatch.setattr("nginx_manager.execute_command", MagicMock(return_value=(0, "", "")))
    monkeypatch.setattr("nginx_manager._systemctl_status_check", MagicMock(return_value=True))
    port = 8080
    sample_data = {
        1: (
            port,
            LocationConfig.from_integration_data(
                {**SAMPLE_INTEGRATION_DATA, "backends": '["http://10.10.10.1:80"]'}
            ),
        )
    }

    nginx_manager.update_and_load_config(sample_data, mock_instance_name)

    config_content = nginx_manager._get_sites_enabled_path(str(port)).read_text()
    assert "max_size" not in config_content


def test_location_contains_proxy_cache_lock(monkeypatch, patch_nginx_manager: None):
    """
    arrange: Valid configuration.
    act: Generate nginx site config.
    assert: Location block contains proxy_cache_lock on.
    """
    mock_instance_name = "mock-test_0"
    monkeypatch.setattr("nginx_manager.execute_command", MagicMock(return_value=(0, "", "")))
    monkeypatch.setattr("nginx_manager._systemctl_status_check", MagicMock(return_value=True))
    port = 8080
    sample_data = {
        1: (
            port,
            LocationConfig.from_integration_data(
                {**SAMPLE_INTEGRATION_DATA, "backends": '["http://10.10.10.1:80"]'}
            ),
        )
    }

    nginx_manager.update_and_load_config(sample_data, mock_instance_name)

    config_content = nginx_manager._get_sites_enabled_path(str(port)).read_text()
    assert "proxy_cache_lock on" in config_content
    assert "proxy_cache_lock_age 300s" in config_content
    assert "proxy_cache_lock_timeout 300s" in config_content


def test_get_logged_client_address_directive_disabled():
    """
    arrange: No client IP hash salt.
    act: Call _get_logged_client_address_directive.
    assert: Returns a plain "set" directive using $remote_addr.
    """
    directive = nginx_manager._get_logged_client_address_directive(None)

    assert isinstance(directive, nginx_manager.nginx.Key)
    assert directive.name == "set"
    assert directive.value == "$logged_client_address $remote_addr"


def test_get_logged_client_address_directive_enabled():
    """
    arrange: A configured client IP hash salt.
    act: Call _get_logged_client_address_directive.
    assert: Returns a Lua block hashing the client address with the salt module.
    """
    directive = nginx_manager._get_logged_client_address_directive("some-salt")

    assert isinstance(directive, nginx_manager.NginxLuaSection)
    assert directive.name == "set_by_lua_block $logged_client_address"
    assert 'require "sha2"' in directive.content
    assert f'require "{nginx_manager.NGINX_CLIENT_IP_SALT_LUA_MODULE}"' in directive.content
    assert "sha2.sha256(salt .. ngx.var.remote_addr)" in directive.content


def test_write_client_ip_hash_salt_writes_file(patch_nginx_manager: None):
    """
    arrange: A salt value.
    act: Call _write_client_ip_hash_salt.
    assert: The Lua module file is written base64-encoded with restrictive permissions.
    """
    nginx_manager._write_client_ip_hash_salt("some-salt")

    content = nginx_manager.NGINX_CLIENT_IP_SALT_LUA_PATH.read_text(encoding="utf-8")
    assert content.startswith('return "')
    prefix_len = len('return "')
    encoded = content.strip()[prefix_len:-1]
    assert base64.b64decode(encoded).decode("utf-8") == "some-salt"
    mode = nginx_manager.NGINX_CLIENT_IP_SALT_LUA_PATH.stat().st_mode & 0o777
    assert mode == 0o640
    dir_mode = nginx_manager.NGINX_SECRETS_PATH.stat().st_mode & 0o777
    assert dir_mode == 0o750


def test_write_client_ip_hash_salt_overwrites_previous_salt(patch_nginx_manager: None):
    """
    arrange: A salt module already written for an old salt value.
    act: Call _write_client_ip_hash_salt with a new salt value.
    assert: The module file now contains the new salt, not the old one.
    """
    nginx_manager._write_client_ip_hash_salt("old-salt")

    nginx_manager._write_client_ip_hash_salt("new-salt")

    content = nginx_manager.NGINX_CLIENT_IP_SALT_LUA_PATH.read_text(encoding="utf-8")
    prefix_len = len('return "')
    encoded = content.strip()[prefix_len:-1]
    assert base64.b64decode(encoded).decode("utf-8") == "new-salt"


def test_update_config_logs_plaintext_client_address_by_default(
    monkeypatch, patch_nginx_manager: None
):
    """
    arrange: Valid configuration, no client IP hash salt.
    act: Generate nginx site config.
    assert: The server block sets $logged_client_address from $remote_addr directly.
    """
    mock_instance_name = "mock-test_0"
    monkeypatch.setattr("nginx_manager.execute_command", MagicMock(return_value=(0, "", "")))
    monkeypatch.setattr("nginx_manager._systemctl_status_check", MagicMock(return_value=True))
    port = 8080
    sample_data = {1: (port, LocationConfig.from_integration_data(SAMPLE_INTEGRATION_DATA))}

    nginx_manager.update_and_load_config(sample_data, mock_instance_name)

    config_content = nginx_manager._get_sites_enabled_path(str(port)).read_text()
    assert "set $logged_client_address $remote_addr;" in config_content
    assert nginx_manager.NGINX_MAIN_LOG_FORMAT_NAME in config_content
    assert "$logged_client_address" in config_content


def test_update_config_disabling_salt_removes_module_only_after_successful_reload(
    monkeypatch, patch_nginx_manager: None
):
    """
    arrange: A previously written salt module, and a mock reload command that fails.
    act: Call update_and_load_config with client_ip_hash_salt=None.
    assert: The module is left in place, since the previous, still-active hashed
        configuration was never actually reloaded away and may still need it.
    """
    nginx_manager._write_client_ip_hash_salt("old-salt")
    monkeypatch.setattr("nginx_manager.execute_command", MagicMock(return_value=(1, "", "boom")))
    monkeypatch.setattr("nginx_manager._systemctl_status_check", MagicMock(return_value=True))
    mock_instance_name = "mock-test_0"
    port = 8080
    sample_data = {1: (port, LocationConfig.from_integration_data(SAMPLE_INTEGRATION_DATA))}

    nginx_manager.update_and_load_config(sample_data, mock_instance_name, client_ip_hash_salt=None)

    assert nginx_manager.NGINX_CLIENT_IP_SALT_LUA_PATH.exists()


def test_update_config_disabling_salt_removes_module_after_reload(
    monkeypatch, patch_nginx_manager: None
):
    """
    arrange: A previously written salt module, and a mock reload command that succeeds.
    act: Call update_and_load_config with client_ip_hash_salt=None.
    assert: The module is removed, since nginx has confirmed it reloaded to a configuration
        that no longer references it.
    """
    nginx_manager._write_client_ip_hash_salt("old-salt")
    monkeypatch.setattr("nginx_manager.execute_command", MagicMock(return_value=(0, "", "")))
    monkeypatch.setattr("nginx_manager._systemctl_status_check", MagicMock(return_value=True))
    mock_instance_name = "mock-test_0"
    port = 8080
    sample_data = {1: (port, LocationConfig.from_integration_data(SAMPLE_INTEGRATION_DATA))}

    nginx_manager.update_and_load_config(sample_data, mock_instance_name, client_ip_hash_salt=None)

    assert not nginx_manager.NGINX_CLIENT_IP_SALT_LUA_PATH.exists()


def test_update_config_logs_hashed_client_address_when_salt_configured(
    monkeypatch, patch_nginx_manager: None
):
    """
    arrange: Valid configuration with a client IP hash salt.
    act: Generate nginx site config.
    assert: The server block hashes the client address via a Lua block and the salt
        module is written to disk.
    """
    mock_instance_name = "mock-test_0"
    monkeypatch.setattr("nginx_manager.execute_command", MagicMock(return_value=(0, "", "")))
    monkeypatch.setattr("nginx_manager._systemctl_status_check", MagicMock(return_value=True))
    port = 8080
    sample_data = {1: (port, LocationConfig.from_integration_data(SAMPLE_INTEGRATION_DATA))}

    nginx_manager.update_and_load_config(
        sample_data, mock_instance_name, client_ip_hash_salt="some-salt"
    )

    config_content = nginx_manager._get_sites_enabled_path(str(port)).read_text()
    assert "set_by_lua_block $logged_client_address" in config_content
    assert nginx_manager.NGINX_CLIENT_IP_SALT_LUA_PATH.exists()


def test_update_config_enabling_salt_writes_module_before_reload(
    monkeypatch, patch_nginx_manager: None
):
    """
    arrange: No pre-existing salt module, and a mock reload command that records whether
        the module already exists at the moment it is invoked.
    act: Call update_and_load_config with a new client_ip_hash_salt.
    assert: The module already exists by the time the reload command runs, so no worker
        started as part of that reload can ever find it missing.
    """
    assert not nginx_manager.NGINX_CLIENT_IP_SALT_LUA_PATH.exists()
    module_existed_during_reload = []

    def _record_and_succeed(cmd):
        """Record whether the salt module exists during the reload command.

        Args:
            cmd: The command that would have been executed.

        Returns:
            A tuple mimicking a successful execute_command call.
        """
        if cmd[:3] == ["sudo", nginx_manager.NGINX_BIN, "-s"]:
            module_existed_during_reload.append(
                nginx_manager.NGINX_CLIENT_IP_SALT_LUA_PATH.exists()
            )
        return 0, "", ""

    fake_execute_command = MagicMock(side_effect=_record_and_succeed)
    monkeypatch.setattr("nginx_manager.execute_command", fake_execute_command)
    monkeypatch.setattr("nginx_manager._systemctl_status_check", MagicMock(return_value=True))
    mock_instance_name = "mock-test_0"
    port = 8080
    sample_data = {1: (port, LocationConfig.from_integration_data(SAMPLE_INTEGRATION_DATA))}

    nginx_manager.update_and_load_config(
        sample_data, mock_instance_name, client_ip_hash_salt="new-salt"
    )

    assert module_existed_during_reload == [True]
    assert nginx_manager.NGINX_CLIENT_IP_SALT_LUA_PATH.exists()


S3_LOCATION_DATA = {
    **SAMPLE_INTEGRATION_DATA,
    "backend_hostname": "radosgw.example.com",
    "s3_bucket": "example-cache-site",
    "s3_endpoint": "http://radosgw.example.com",
    "s3_region": "default",
}
S3_CREDENTIALS_PAIR = ("AKIDEXAMPLE", "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY")


def _with_s3(config: LocationConfig) -> LocationConfig:
    """Return the configuration with S3 signing enabled for example-cache-site.

    Args:
        config: A location configuration.

    Returns:
        The same configuration, signing its backend requests.
    """
    access_key, secret_key = S3_CREDENTIALS_PAIR
    s3 = S3Config(
        bucket="example-cache-site",
        region="default",
        access_key=access_key,
        secret_key=secret_key,  # type: ignore[arg-type]
    )
    return config.model_copy(update={"s3": s3})


def _patch_successful_reload(monkeypatch: pytest.MonkeyPatch) -> None:
    """Make the nginx configuration check and reload succeed.

    Args:
        monkeypatch: The pytest monkeypatch fixture.
    """
    monkeypatch.setattr("nginx_manager.execute_command", MagicMock(return_value=(0, "", "")))
    monkeypatch.setattr("nginx_manager._systemctl_status_check", MagicMock(return_value=True))


def _s3_location_config() -> LocationConfig:
    """Return a LocationConfig with S3 signing enabled over an HTTP backend."""
    return _with_s3(LocationConfig.from_integration_data(S3_LOCATION_DATA))


def test_get_location_config_keys_s3_signs_requests(patch_nginx_manager: None):
    """
    arrange: A LocationConfig with S3 signing over an HTTP backend.
    act: Call _get_location_config_keys.
    assert: The location only allows GET/HEAD, sets the signing inputs, includes the site's
        credentials file, proxies to $s3_uri with the signed headers, keys the cache on
        $s3_uri, sets the signed Host header and hides backend errors and headers.
    """
    keys = nginx_manager._get_location_config_keys(_s3_location_config(), "backend-30001", "30001")

    content = nginx.dumps(nginx.Conf(nginx.Location("/", *keys)))
    assert "limit_except GET HEAD {\n        deny all;\n    }" in content
    assert 'set $s3_bucket "example-cache-site";' in content
    assert 'set $s3_region "default";' in content
    assert 'set $s3_host "radosgw.example.com";' in content
    assert f"include {nginx_manager.NGINX_SECRETS_PATH / 's3_30001.conf'};" in content
    assert "proxy_pass http://backend-30001$s3_uri;" in content
    assert "proxy_set_header Authorization $s3_auth;" in content
    assert "proxy_set_header x-amz-date $s3_date;" in content
    assert "proxy_set_header x-amz-content-sha256 $s3_payload_hash;" in content
    assert "proxy_cache_key $s3_uri;" in content
    # Host is part of the signature, so it is set even though the backend is plain HTTP.
    assert "proxy_set_header Host radosgw.example.com;" in content
    assert "proxy_intercept_errors on;" in content
    assert f"error_page 403 404 {nginx_s3.NOT_FOUND_LOCATION};" in content
    assert "proxy_hide_header x-amz-request-id;" in content
    assert "http://backend-30001/;" not in content
    assert "proxy_ssl_verify" not in content
    assert S3_CREDENTIALS_PAIR[1] not in content


def test_get_location_config_keys_s3_https_adds_tls_once(patch_nginx_manager: None):
    """
    arrange: A LocationConfig with S3 signing over an HTTPS backend.
    act: Call _get_location_config_keys.
    assert: TLS verification is configured and the Host header is set exactly once.
    """
    data = {
        **S3_LOCATION_DATA,
        "backends": '["https://10.10.1.1:443"]',
        "s3_endpoint": "https://radosgw.example.com",
    }
    config = _with_s3(LocationConfig.from_integration_data(data))

    keys = nginx_manager._get_location_config_keys(config, "backend-30001", "30001")

    content = nginx.dumps(nginx.Conf(nginx.Location("/", *keys)))
    assert "proxy_pass https://backend-30001$s3_uri;" in content
    assert "proxy_ssl_verify on;" in content
    assert content.count("proxy_set_header Host ") == 1


def test_get_location_config_keys_http_without_s3_has_no_host_header(patch_nginx_manager: None):
    """
    arrange: A plain HTTP LocationConfig with a backend hostname but no S3 signing.
    act: Call _get_location_config_keys.
    assert: The Host header is left unchanged, as before this feature.
    """
    data = {**SAMPLE_INTEGRATION_DATA, "backend_hostname": "backend.example.com"}
    config = LocationConfig.from_integration_data(data)

    keys = nginx_manager._get_location_config_keys(config, "backend-1")

    assert not any("proxy_set_header Host" in k.as_strings for k in keys)


def test_update_config_with_s3_writes_credentials_and_loads_njs(
    monkeypatch: pytest.MonkeyPatch, patch_nginx_manager: None
):
    """
    arrange: An S3 site configuration.
    act: Call update_and_load_config.
    assert: The site's root-only credentials file holds the base64-encoded keys and not the
        raw secret key, the njs module and signing code are loaded, and the server block
        answers directory paths and intercepted errors itself.
    """
    _patch_successful_reload(monkeypatch)
    port = 30001

    nginx_manager.update_and_load_config({1: (port, _s3_location_config())}, "mock-test_0")

    credentials_path = nginx_manager.NGINX_SECRETS_PATH / f"s3_{port}.conf"
    credentials = credentials_path.read_text()
    access_key, secret_key = S3_CREDENTIALS_PAIR
    assert f'set $s3_access_key "{base64.b64encode(access_key.encode()).decode()}";' in credentials
    assert f'set $s3_secret_key "{base64.b64encode(secret_key.encode()).decode()}";' in credentials
    assert secret_key not in credentials
    assert credentials_path.stat().st_mode & 0o777 == 0o600

    site_config = nginx_manager._get_sites_enabled_path(str(port)).read_text()
    assert secret_key not in site_config
    assert "location ~ /$" in site_config
    assert f"location {nginx_s3.NOT_FOUND_LOCATION}" in site_config

    modules = (nginx_manager.NGINX_MODULES_ENABLED_PATH / "lua_upstream.conf").read_text()
    assert f"load_module {nginx_s3.NJS_MODULE};" in modules
    signing = nginx_manager._get_http_config_path(nginx_manager.NGINX_S3_SIGNING_CONF_NAME)
    signing_config = signing.read_text()
    assert f"js_path {nginx_manager.NGINX_NJS_PATH}/;" in signing_config
    assert "js_import s3_sign from s3_sign.js;" in signing_config
    assert "js_set $s3_auth s3_sign.auth;" in signing_config


def test_update_config_without_s3_does_not_load_njs(
    monkeypatch: pytest.MonkeyPatch, patch_nginx_manager: None
):
    """
    arrange: A plain site configuration.
    act: Call update_and_load_config.
    assert: Neither the njs module nor the signing code are loaded.
    """
    _patch_successful_reload(monkeypatch)
    plain_config = LocationConfig.from_integration_data(SAMPLE_INTEGRATION_DATA)

    nginx_manager.update_and_load_config({1: (30001, plain_config)}, "mock-test_0")

    modules = (nginx_manager.NGINX_MODULES_ENABLED_PATH / "lua_upstream.conf").read_text()
    assert nginx_s3.NJS_MODULE not in modules
    assert not nginx_manager._get_http_config_path(
        nginx_manager.NGINX_S3_SIGNING_CONF_NAME
    ).exists()


def test_update_config_removes_stale_s3_credentials(
    monkeypatch: pytest.MonkeyPatch, patch_nginx_manager: None
):
    """
    arrange: The credentials file of an S3 site that no longer exists.
    act: Call update_and_load_config with only a plain site.
    assert: The stale credentials file is removed.
    """
    _patch_successful_reload(monkeypatch)
    nginx_s3.write_credentials(
        nginx_manager.NGINX_SECRETS_PATH,
        "30005",
        _s3_location_config().s3,
        "www-data",  # type: ignore[arg-type]
    )
    plain_config = LocationConfig.from_integration_data(SAMPLE_INTEGRATION_DATA)

    nginx_manager.update_and_load_config({1: (30001, plain_config)}, "mock-test_0")

    assert not (nginx_manager.NGINX_SECRETS_PATH / "s3_30005.conf").exists()
