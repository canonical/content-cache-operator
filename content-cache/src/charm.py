#!/usr/bin/env python3

# Copyright 2025 Canonical Ltd.
# See LICENSE file for licensing details.

"""The content-cache charm."""

import json
import logging
from pathlib import Path

import ops
from charmlibs.interfaces.certificate_transfer import (
    CertificateTransferRequires,
)
from charms.grafana_agent.v0.cos_agent import COSAgentProvider
from charms.tls_certificates_interface.v4.tls_certificates import (
    CertificateAvailableEvent,
    CertificateRequestAttributes,
    Mode,
    TLSCertificatesRequiresV4,
)

import ca_certs
import certificates
import nginx_manager
from cache_config.v0.cache_config import CacheConfigProvider
from certificates import FRONTEND_CERT_COMMON_NAME
from errors import (
    CACertificateFileError,
    ConfigurationError,
    IntegrationDataError,
    NginxConfigurationAggregateError,
    NginxFileError,
    NginxSetupError,
    NginxStopError,
    TLSCertificateFileError,
    TLSCertificateNotAvailableError,
)
from state import (
    CACHE_CONFIG_INTEGRATION_NAME,
    NginxConfig,
    NginxConfigResult,
    get_cache_backend_url,
    get_client_ip_hash_salt,
    get_nginx_config,
    is_client_ip_hash_salt_secret,
)

logger = logging.getLogger(__name__)

WAIT_FOR_CONFIG_MESSAGE = "Waiting for integration with config charm"
INVALID_CACHE_CONFIG_MESSAGE = "Invalid cache-config data"
NGINX_NOT_READY_MESSAGE = "Nginx is not ready"
RECEIVED_NGINX_CONFIG_MESSAGE = "Received nginx configuration"
CERTIFICATE_TRANSFER_INTEGRATION_NAME = "receive-ca-cert"
CERTIFICATE_INTEGRATION_NAME = "certificates"
WAIT_FOR_TLS_CERT_MESSAGE = "Waiting for TLS certificate"
WAIT_FOR_PORT_MESSAGE = "Waiting for port assignment"
WAIT_FOR_NETWORK_ADDRESS_MESSAGE = "Waiting for network address"
WAIT_FOR_S3_CREDENTIALS_MESSAGE = "Waiting for S3 credentials"

NGINX_PORT_RANGE_START = 30000
NGINX_PORT_RANGE_SIZE = 200

PEER_RELATION_NAME = "content-cache-peers"
PORT_MAP_FIELD = "port-map"
NEXT_OFFSET_FIELD = "next-offset"


class ContentCacheCharm(ops.CharmBase):
    """Charm the application."""

    def __init__(self, framework: ops.Framework) -> None:
        """Initialize the object.

        Args:
            framework: The ops framework.
        """
        super().__init__(framework)

        self._cache_config = CacheConfigProvider(self, CACHE_CONFIG_INTEGRATION_NAME)
        self._cos_agent = COSAgentProvider(charm=self)
        self._certificate_transfer = CertificateTransferRequires(
            self, CERTIFICATE_TRANSFER_INTEGRATION_NAME
        )
        self._tls_certificates = TLSCertificatesRequiresV4(
            charm=self,
            relationship_name=CERTIFICATE_INTEGRATION_NAME,
            certificate_requests=[
                CertificateRequestAttributes(common_name=FRONTEND_CERT_COMMON_NAME)
            ],
            mode=Mode.UNIT,
        )

        framework.observe(self.on.start, self._on_start)
        framework.observe(self.on.upgrade_charm, self._on_upgrade_charm)
        framework.observe(self.on.stop, self._on_stop)
        framework.observe(self.on.update_status, self._on_update_status)
        framework.observe(self.on.config_changed, self._on_config_changed)
        framework.observe(self.on.secret_changed, self._on_secret_changed)
        framework.observe(
            self.on[PEER_RELATION_NAME].relation_created,
            self._on_peer_relation_changed,
        )
        framework.observe(
            self.on[PEER_RELATION_NAME].relation_changed,
            self._on_peer_relation_changed,
        )
        framework.observe(
            self.on[CACHE_CONFIG_INTEGRATION_NAME].relation_created,
            self._on_cache_config_relation_created,
        )
        framework.observe(
            self.on[CACHE_CONFIG_INTEGRATION_NAME].relation_changed,
            self._on_cache_config_relation_changed,
        )
        framework.observe(
            self.on[CACHE_CONFIG_INTEGRATION_NAME].relation_broken,
            self._on_cache_config_relation_broken,
        )
        framework.observe(
            self._certificate_transfer.on.certificate_set_updated,
            self._on_certificate_transfer_changed,
        )
        framework.observe(
            self._certificate_transfer.on.certificates_removed,
            self._on_certificate_transfer_changed,
        )
        # Also observe raw relation events to handle V0-format providers
        # (e.g. self-signed-certificates) that the library doesn't parse and
        # therefore never fires certificate_set_updated / certificates_removed for.
        framework.observe(
            self.on[CERTIFICATE_TRANSFER_INTEGRATION_NAME].relation_changed,
            self._on_certificate_transfer_changed,
        )
        framework.observe(
            self.on[CERTIFICATE_TRANSFER_INTEGRATION_NAME].relation_broken,
            self._on_certificate_transfer_changed,
        )
        framework.observe(
            self.on[CERTIFICATE_INTEGRATION_NAME].relation_created,
            self._on_tls_certificates_relation_created,
        )
        framework.observe(
            self._tls_certificates.on.certificate_available,
            self._on_tls_certificate_available,
        )
        framework.observe(
            self.on[CERTIFICATE_INTEGRATION_NAME].relation_broken,
            self._on_tls_certificates_relation_broken,
        )

    def _on_start(self, _: ops.StartEvent) -> None:
        """Handle start event."""
        self._nginx_initialize()
        try:
            self._rebuild_ca_bundle()
        except CACertificateFileError:
            return
        self._load_nginx_config()

    def _on_upgrade_charm(self, _: ops.UpgradeCharmEvent) -> None:
        """Handle upgrade-charm event.

        Juju does not re-run the start hook on upgrade, so vendored nginx modules (e.g.
        sha2.lua) added by a later charm revision would otherwise never be installed on
        units upgrading from an older revision. Re-running the (idempotent) initialization
        here ensures they are present before reconciliation loads a config that needs them.
        """
        self._nginx_initialize()
        self._load_nginx_config()

    def _on_stop(self, _: ops.StopEvent) -> None:
        """Handle the stop event."""
        self._nginx_stop()

    def _on_update_status(self, _: ops.UpdateStatusEvent) -> None:
        """Handle update status event."""
        self._load_nginx_config()

    def _on_cache_config_relation_created(self, _: ops.RelationCreatedEvent) -> None:
        """Handle config relation created event.

        Reconciling shares the relation's S3 encryption key straight away, so a requirer
        using a private S3 bucket can send its encrypted credentials without waiting.
        """
        self._load_nginx_config()

    def _on_cache_config_relation_changed(self, _: ops.RelationChangedEvent) -> None:
        """Handle config relation changed event."""
        self._load_nginx_config()

    def _on_config_changed(self, _: ops.ConfigChangedEvent) -> None:
        """Handle config-changed event."""
        self._load_nginx_config()

    def _on_secret_changed(self, event: ops.SecretChangedEvent) -> None:
        """Handle secret-changed event (e.g. client-ip-hash-salt rotation).

        Args:
            event: The event information, used to ignore rotations of secrets other
                than the configured client-ip-hash-salt secret.
        """
        if not is_client_ip_hash_salt_secret(self, event.secret.id):
            return
        self._load_nginx_config()

    def _on_cache_config_relation_broken(self, event: ops.RelationBrokenEvent) -> None:
        """Handle config relation broken event."""
        self._cache_config.clear_cache_backend(event.relation.id)
        self._release_port(event.relation.id)
        self._cache_config.remove_s3_encryption_secret(event.relation.id)
        self._load_nginx_config(broken_relation_id=event.relation.id)

    def _on_peer_relation_changed(self, _: ops.RelationChangedEvent) -> None:
        """Handle peer relation changed: re-derive nginx from the shared port map."""
        self._load_nginx_config()

    def _rebuild_ca_bundle(self) -> None:
        """Rebuild the CA bundle from all active cert-transfer relations.

        Reads all active ``receive-ca-cert`` relations and writes every CA cert
        found to a single bundle file, replacing any previously written bundle.
        Handles V1 (app databag, JSON-encoded list) and V0 (unit databag,
        ``ca``/``chain`` fields) provider formats.

        Raises:
            CACertificateFileError: If writing the bundle file fails.
        """
        all_certs: list[str] = []
        for rel in self.model.relations[CERTIFICATE_TRANSFER_INTEGRATION_NAME]:
            if not rel.active:
                continue
            certs = _certs_from_relation(rel)
            if certs:
                all_certs.extend(certs)
            else:
                logger.debug("No cert data found in relation %s databags", rel.id)
        try:
            ca_certs.write_ca_bundle(all_certs)
        except CACertificateFileError:
            logger.exception("Failed to write CA bundle")
            self.unit.status = ops.BlockedStatus("Failed to write CA certificate to disk")
            raise

    def _on_certificate_transfer_changed(self, _: ops.EventBase) -> None:
        """Handle any certificate-transfer change — rebuild bundle and reconfigure."""
        try:
            self._rebuild_ca_bundle()
        except CACertificateFileError:
            return
        self._load_nginx_config()

    def _on_tls_certificates_relation_created(self, _: ops.RelationCreatedEvent) -> None:
        """Handle certificates relation created — enter WaitingStatus until cert arrives."""
        self._load_nginx_config()

    def _on_tls_certificate_available(self, _: CertificateAvailableEvent) -> None:
        """Handle TLS certificate available event — write cert and serve HTTPS."""
        try:
            certificates.write_certificate(
                "root",
                nginx_manager.NGINX_CERTIFICATES_PATH,
                self._tls_certificates,
            )
        except TLSCertificateFileError:
            logger.exception("Failed to write TLS certificate to disk")
            self.unit.status = ops.BlockedStatus("Failed to write TLS certificate to disk")
            return
        except TLSCertificateNotAvailableError:
            # The library fired certificate_available but get_assigned_certificate
            # returned nothing (e.g. transient timing).  Stay in WaitingStatus;
            # the next certificates-relation-changed event will retry.
            logger.warning("TLS certificate not yet available; waiting for next event")
            self.unit.status = ops.WaitingStatus(WAIT_FOR_TLS_CERT_MESSAGE)
            return
        self._load_nginx_config()

    def _on_tls_certificates_relation_broken(self, _: ops.RelationBrokenEvent) -> None:
        """Handle certificates relation broken — delete cert and revert to HTTP."""
        cert_path = nginx_manager.NGINX_CERTIFICATES_PATH / f"{FRONTEND_CERT_COMMON_NAME}.pem"
        try:
            cert_path.unlink(missing_ok=True)
        except OSError:
            logger.exception("Failed to remove certificate file %s", cert_path)
            self.unit.status = ops.BlockedStatus("Failed to remove TLS certificate file")
            return
        self._load_nginx_config(tls_cert_removed=True)

    def _get_cache_cert_path(self) -> Path | None:
        """Return the frontend cert path if TLS termination is active, else None.

        Returns None if no certificates relation is present or the certificate
        file has not yet been written; does not set unit status.
        """
        if self.model.get_relation(CERTIFICATE_INTEGRATION_NAME) is None:
            return None
        cert_path = nginx_manager.NGINX_CERTIFICATES_PATH / f"{FRONTEND_CERT_COMMON_NAME}.pem"
        return cert_path if cert_path.exists() else None

    def _update_status_with_nginx(self) -> None:
        """Set the charm status according to nginx status."""
        if not nginx_manager.health_check():
            self.unit.status = ops.MaintenanceStatus(NGINX_NOT_READY_MESSAGE)
            return

        self.unit.status = ops.ActiveStatus()

    def _resolve_ported_config(
        self, nginx_config: NginxConfig, broken_relation_id: int | None
    ) -> tuple[dict, bool] | None:
        """Resolve each relation's config to its shared port.

        The leader allocates/prunes ports in the peer databag; followers read them.

        Args:
            nginx_config: The valid per-relation nginx configuration.
            broken_relation_id: Id of a departing relation to exclude from allocation,
                publication and pruning, if any. During relation-broken, remote data for
                this relation may still be visible to ops, so it must be excluded
                explicitly rather than relying on it being absent from ``nginx_config``.

        Returns:
            A ``(ported_config, awaiting_port)`` tuple, or None if the peer relation is not
            yet established (in which case the unit status is set to waiting and backends
            are cleared).
        """
        if self._peer_relation() is None:
            self.unit.status = ops.WaitingStatus(WAIT_FOR_PORT_MESSAGE)
            self._clear_cache_backend()
            return None

        if broken_relation_id is not None:
            nginx_config = {
                rel_id: config
                for rel_id, config in nginx_config.items()
                if rel_id != broken_relation_id
            }

        existing_ids = {rel.id for rel in self.model.relations[CACHE_CONFIG_INTEGRATION_NAME]}
        if broken_relation_id is not None:
            existing_ids.discard(broken_relation_id)

        if self.unit.is_leader():
            port_map = self._ensure_ports(set(nginx_config), existing_ids)
        else:
            port_map = self._read_port_map()

        ported_config = {}
        awaiting_port = False
        for rel_id, config in nginx_config.items():
            port = port_map.get(str(rel_id))
            if port is None:
                awaiting_port = True
                continue
            ported_config[rel_id] = (port, config)
        return ported_config, awaiting_port

    def _load_nginx_config(
        self, tls_cert_removed: bool = False, broken_relation_id: int | None = None
    ) -> None:
        """Validate the configuration and load to integration.

        Args:
            tls_cert_removed: Set to True when called from the certificates relation-broken
                handler. Bypasses the "waiting for TLS cert" guard so nginx is reconfigured
                back to HTTP even though the departing relation is still visible to ops.
            broken_relation_id: When called from cache-config relation-broken, the id of the
                departing relation, so its port is pruned even though ops may still list it.
        """
        # Shared before anything else (including the nginx checks below) so a requirer
        # waiting for the key to encrypt its S3 credentials is never held up by an
        # unrelated problem on this side.
        self._share_s3_encryption_keys(broken_relation_id)

        # Juju can fire reconciliation-triggering events (e.g. config-changed,
        # secret-changed, peer relation-changed) before the start hook has installed
        # nginx. Skip reconciling in that case; _on_start calls this again once nginx
        # is installed, and later events will pick up any changes missed meanwhile.
        if not nginx_manager.is_installed():
            return

        # Resolved first so an invalid salt config blocks the unit before anything else is
        # attempted. The salt module itself is only written or removed inside
        # _apply_nginx_config, tied to a config reload, so a config that is still active
        # (e.g. while an early return below waits for a backend port) never has its salt
        # module pulled out from under it.
        client_ip_hash_salt, blocked = self._resolve_client_ip_hash_salt()
        if blocked:
            return

        nginx_config = self._get_config_and_update_status(broken_relation_id)
        if nginx_config is None:
            self._clear_cache_backend()
            return

        resolved = self._resolve_ported_config(nginx_config.configs, broken_relation_id)
        if resolved is None:
            return
        ported_config, awaiting_port = resolved

        cache_cert_path = self._get_cache_cert_path()
        if self._is_waiting_for_tls_cert(cache_cert_path, tls_cert_removed):
            self.unit.status = ops.WaitingStatus(WAIT_FOR_TLS_CERT_MESSAGE)
            self._clear_cache_backend()
            return

        if not ported_config:
            self.unit.status = ops.WaitingStatus(WAIT_FOR_PORT_MESSAGE)
            self._clear_cache_backend()
            return

        status_message = self._apply_nginx_config(
            ported_config, cache_cert_path, client_ip_hash_salt
        )

        self._update_status_with_nginx()
        if isinstance(self.unit.status, ops.ActiveStatus):
            if awaiting_port:
                self.unit.status = ops.WaitingStatus(WAIT_FOR_PORT_MESSAGE)
            elif nginx_config.pending_s3_relation_ids - {broken_relation_id}:
                self.unit.status = ops.WaitingStatus(WAIT_FOR_S3_CREDENTIALS_MESSAGE)
            else:
                status_message = self._with_invalid_relations_status(
                    status_message, nginx_config.invalid_relation_ids
                )
                self.unit.status = ops.ActiveStatus(status_message)
            self.unit.set_ports(*{port for port, _ in ported_config.values()})
            self._write_cache_backends(ported_config, cache_cert_path)
        else:
            self._clear_cache_backend()

    def _share_s3_encryption_keys(self, broken_relation_id: int | None) -> None:
        """Share the S3 encryption key on every cache-config relation (leader only).

        Args:
            broken_relation_id: Id of a departing relation to skip, if any.
        """
        for relation in self.model.relations[CACHE_CONFIG_INTEGRATION_NAME]:
            if relation.id != broken_relation_id:
                self._cache_config.ensure_s3_encryption_secret(relation)

    @staticmethod
    def _with_invalid_relations_status(status_message: str, invalid_ids: set[int]) -> str:
        """Add invalid cache-config relations to the active status message."""
        if not invalid_ids:
            return status_message
        invalid_message = "Ignoring invalid cache-config data from relation(s): " + ", ".join(
            str(relation_id) for relation_id in sorted(invalid_ids)
        )
        return f"{invalid_message}; {status_message}" if status_message else invalid_message

    def _apply_nginx_config(
        self,
        ported_config: dict,
        cache_cert_path: Path | None,
        client_ip_hash_salt: str | None,
    ) -> str:
        """Update and load the nginx configuration.

        Args:
            ported_config: The port-assigned configuration to render.
            cache_cert_path: The frontend TLS certificate path, or None for HTTP.
            client_ip_hash_salt: The salt used to hash client IPs, or None to disable it.

        Returns:
            A status message describing partial failures, or "" if fully successful.

        Raises:
            NginxFileError: File operation errors while updating nginx configuration files.
        """
        try:
            nginx_manager.update_and_load_config(
                ported_config,
                self._get_instance_name(),
                frontend_cert_path=cache_cert_path,
                client_ip_hash_salt=client_ip_hash_salt,
            )
        except NginxFileError:
            logger.exception(
                "Failed to update nginx config file, going to error state for retries"
            )
            raise
        except NginxConfigurationAggregateError as err:
            logger.exception("Found error with configuration for hosts: %s", err.hosts)
            logger.warning(
                "Any hosts configuration without errors will be served on content cache"
            )
            return f"Error for host: {err.hosts}"
        return ""

    def _is_waiting_for_tls_cert(
        self, cache_cert_path: Path | None, tls_cert_removed: bool
    ) -> bool:
        """Check whether reconciliation should wait for a frontend TLS certificate.

        Args:
            cache_cert_path: The resolved frontend certificate path, or None if absent.
            tls_cert_removed: True when called from the certificates relation-broken handler.

        Returns:
            True if a certificates relation exists but no certificate is available yet.
        """
        return (
            cache_cert_path is None
            and not tls_cert_removed
            and self.model.get_relation(CERTIFICATE_INTEGRATION_NAME) is not None
        )

    def _resolve_client_ip_hash_salt(self) -> tuple[str | None, bool]:
        """Resolve the client IP hash salt config, blocking the unit if it is invalid.

        Returns:
            A tuple of (salt, blocked). blocked is True when the salt configuration was
            invalid; the unit status has already been set to blocked in that case and the
            caller should abort reconciliation without further processing.
        """
        try:
            return get_client_ip_hash_salt(self), False
        except ConfigurationError as err:
            self.unit.status = ops.BlockedStatus(str(err))
            self._clear_cache_backend()
            return None, True

    def _write_cache_backends(self, ported_config: dict, cache_cert_path: Path | None) -> None:
        """Write cache-backend URLs to all cache-config relation databags."""
        for rel_id, (port, _) in ported_config.items():
            rel = self.model.get_relation(CACHE_CONFIG_INTEGRATION_NAME, rel_id)
            if rel is None:
                continue
            url = get_cache_backend_url(
                self, rel, port, has_cache_cert=cache_cert_path is not None
            )
            if url is None:
                self._cache_config.clear_cache_backend(rel_id)
                self.unit.status = ops.WaitingStatus(WAIT_FOR_NETWORK_ADDRESS_MESSAGE)
                continue
            self._cache_config.publish_cache_backend(rel_id, url)

    def _clear_cache_backend(self) -> None:
        """Clear cache-backend from all cache-config relation databags."""
        for rel in self.model.relations[CACHE_CONFIG_INTEGRATION_NAME]:
            self._cache_config.clear_cache_backend(rel.id)

    def _get_config_and_update_status(
        self, broken_relation_id: int | None = None
    ) -> NginxConfigResult | None:
        """Attempt to get nginx config, updates charm status on failure.

        Args:
            broken_relation_id: Id of a departing relation, never reported as waiting for
                S3 credentials.

        Returns:
            The valid nginx configuration and invalid relation ids if any were found.
        """
        try:
            nginx_config = get_nginx_config(self._cache_config)
        except IntegrationDataError as err:
            logger.error("Invalid cache-config data: %s", err)
            self.unit.status = ops.BlockedStatus(INVALID_CACHE_CONFIG_MESSAGE)
            return None
        if not nginx_config.configs:
            if nginx_config.pending_s3_relation_ids - {broken_relation_id}:
                self.unit.status = ops.WaitingStatus(WAIT_FOR_S3_CREDENTIALS_MESSAGE)
            else:
                self.unit.status = ops.BlockedStatus(WAIT_FOR_CONFIG_MESSAGE)
            return None
        self.unit.status = ops.MaintenanceStatus(RECEIVED_NGINX_CONFIG_MESSAGE)
        return nginx_config

    def _peer_relation(self) -> ops.Relation | None:
        """Return the peer relation, or None if it is not yet established."""
        return self.model.get_relation(PEER_RELATION_NAME)

    def _read_port_map(self) -> dict[str, int]:
        """Read the relation-id -> port map from the peer app databag."""
        rel = self._peer_relation()
        if rel is None:
            return {}
        raw = rel.data[self.app].get(PORT_MAP_FIELD, "")
        return json.loads(raw) if raw else {}

    def _read_next_offset(self) -> int:
        """Read the monotonic allocation cursor from the peer app databag."""
        rel = self._peer_relation()
        if rel is None:
            return 0
        raw = rel.data[self.app].get(NEXT_OFFSET_FIELD, "")
        return int(raw) if raw else 0

    def _ensure_ports(
        self, valid_relation_ids: set[int], existing_relation_ids: set[int]
    ) -> dict[str, int]:
        """Leader-only: allocate ports for valid relations, prune removed ones.

        The peer app databag is the single source of truth. Allocation is monotonic
        (PID-like) to delay port reuse. Only the leader may call this.

        Args:
            valid_relation_ids: Relation ids that currently have valid config and need a port.
            existing_relation_ids: Relation ids that still exist (used to prune stale entries).

        Returns:
            The updated relation-id(str) -> port map.

        Raises:
            RuntimeError: If the port range is exhausted.
        """
        rel = self._peer_relation()
        if rel is None:
            return {}

        port_map = self._read_port_map()
        next_offset = self._read_next_offset()
        changed = False

        existing_keys = {str(rid) for rid in existing_relation_ids}
        for key in list(port_map):
            if key not in existing_keys:
                del port_map[key]
                changed = True

        used = set(port_map.values())
        for rid in sorted(valid_relation_ids):
            key = str(rid)
            if key in port_map:
                continue
            for i in range(NGINX_PORT_RANGE_SIZE):
                offset = (next_offset + i) % NGINX_PORT_RANGE_SIZE
                candidate = NGINX_PORT_RANGE_START + offset
                if candidate not in used:
                    port_map[key] = candidate
                    used.add(candidate)
                    next_offset = (offset + 1) % NGINX_PORT_RANGE_SIZE
                    changed = True
                    break
            else:
                raise RuntimeError(
                    f"Port range exhausted: all {NGINX_PORT_RANGE_SIZE} ports "
                    f"starting at {NGINX_PORT_RANGE_START} are in use"
                )

        if not port_map:
            next_offset = 0

        if changed:
            rel.data[self.app][PORT_MAP_FIELD] = json.dumps(port_map, sort_keys=True)
            rel.data[self.app][NEXT_OFFSET_FIELD] = str(next_offset)
        return port_map

    def _release_port(self, relation_id: int) -> None:
        """Leader-only: remove a relation's port from the peer map.

        Called on cache-config relation-broken so the port is freed even when no
        valid config remains (in which case reconcile early-returns before
        ``_ensure_ports`` would prune it).

        Args:
            relation_id: The id of the departing cache-config relation.
        """
        rel = self._peer_relation()
        if rel is None or not self.unit.is_leader():
            return
        port_map = self._read_port_map()
        if str(relation_id) not in port_map:
            return
        del port_map[str(relation_id)]
        next_offset = 0 if not port_map else self._read_next_offset()
        rel.data[self.app][PORT_MAP_FIELD] = json.dumps(port_map, sort_keys=True)
        rel.data[self.app][NEXT_OFFSET_FIELD] = str(next_offset)

    def _nginx_initialize(self) -> None:
        """Initialize the nginx instance.

        Raises:
            NginxSetupError: Failure to setup nginx.
        """
        try:
            nginx_manager.initialize(self._get_instance_name())
        except NginxSetupError:
            logger.exception("Failed to initialize nginx, going to error state for retries")
            raise

    def _nginx_stop(self) -> None:
        """Stop the nginx instance.

        Raises:
            NginxStopError: Failure to stop nginx.
        """
        try:
            nginx_manager.stop()
        except NginxStopError:
            logger.exception("Failed to stop nginx, going to error state for retries")
            raise

    def _get_instance_name(self) -> str:
        """Get a name to identify this unit.

        The nginx_manager module needs a name that can be used in file path.

        Returns:
            The name.
        """
        return unit_name_to_instance_name(self.unit.name)


def unit_name_to_instance_name(unit_name: str) -> str:
    """Transform the unit name to be filepath friendly instance name.

    This logic is in a separate function, to make testing not duplicate logic/code.

    Args:
        unit_name: The unit name.

    Returns:
        The instance name.
    """
    # Replace "/" as it has meaning in a file path.
    return unit_name.replace("/", "_")


def _certs_from_relation(rel: ops.Relation) -> list[str]:
    """Extract CA certificate strings from a cert-transfer relation's databags.

    Handles V1 format (provider app databag, JSON-encoded "certificates" list)
    and V0 format (provider unit databag, "ca"/"chain" fields).  Older provider
    implementations may omit "chain" and only populate "ca".

    Args:
        rel: The Juju relation to read cert data from.

    Returns:
        A list of non-empty PEM certificate strings, or an empty list if none found.
    """
    certs = _certs_from_v1_app_databag(rel)
    if not certs:
        certs = _certs_from_v0_unit_databags(rel)
    return certs


def _certs_from_v1_app_databag(rel: ops.Relation) -> list[str]:
    """Read V1-format certs from the provider's app databag.

    Args:
        rel: The cert-transfer relation.

    Returns:
        Parsed cert list, or empty list if not present / not parseable.
    """
    provider_data = rel.data.get(rel.app)
    if not provider_data:
        return []
    raw = provider_data.get("certificates")
    if not raw:
        return []
    try:
        parsed = json.loads(raw)
        if isinstance(parsed, list):
            return [c for c in parsed if c]
    except (json.JSONDecodeError, TypeError, ValueError):
        logger.debug("Could not JSON-decode certificates from provider app databag for %s", rel.id)
    return []


def _certs_from_v0_unit_databags(rel: ops.Relation) -> list[str]:
    """Read V0-format certs from provider unit databags.

    Tries "chain" first, then falls back to "ca".  "chain" may be stored
    as a JSON-encoded list or as a raw PEM string.

    Note: we iterate ``rel.data`` (whose internal ``_data`` dict is populated
    at ``Relation`` creation time) rather than ``rel.units``.  The V1
    ``CertificateTransferRequires`` library calls ``relation.units.pop()``
    which mutates the live ``rel.units`` set, so any code that runs
    *after* the V1 library handler (including handlers invoked via the
    ``certificate_set_updated`` custom event) would see an empty set if we
    iterated ``rel.units`` instead.

    Args:
        rel: The cert-transfer relation.

    Returns:
        Cert list extracted from the first unit that has data, or empty list.
    """
    for entity in rel.data:
        if not isinstance(entity, ops.Unit):
            continue
        unit_data = rel.data.get(entity)
        if not unit_data:
            continue
        certs = _parse_chain_field(unit_data.get("chain", ""))
        if not certs:
            ca_raw = unit_data.get("ca", "")
            if isinstance(ca_raw, str) and ca_raw.strip():
                certs = [ca_raw]
        if certs:
            return certs
    return []


def _parse_chain_field(chain_raw: str) -> list[str]:
    """Parse the "chain" field from a V0 unit databag.

    The field may be a JSON-encoded list or a plain PEM string.

    Args:
        chain_raw: The raw string value of the "chain" databag key.

    Returns:
        A list of non-empty cert strings, or empty list.
    """
    if not chain_raw or not isinstance(chain_raw, str):
        return []
    try:
        parsed = json.loads(chain_raw)
        if isinstance(parsed, list):
            return [c for c in parsed if c]
    except (json.JSONDecodeError, ValueError):
        if chain_raw.strip():
            return [chain_raw]
    return []


if __name__ == "__main__":  # pragma: nocover
    ops.main(ContentCacheCharm)
