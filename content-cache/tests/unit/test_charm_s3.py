# Copyright 2026 Canonical Ltd.
# See LICENSE file for licensing details.

"""Scenario tests for the content-cache charm's private S3 backend support."""

import json
import typing
from unittest.mock import MagicMock

from cryptography.fernet import Fernet
from ops import testing

from cache_config.v0.cache_config import encrypt_s3_credentials
from charm import WAIT_FOR_CONFIG_MESSAGE, WAIT_FOR_S3_CREDENTIALS_MESSAGE, ContentCacheCharm
from tests.unit.conftest import SAMPLE_INTEGRATION_DATA

S3_DATA = {
    **SAMPLE_INTEGRATION_DATA,
    "backend_hostname": "radosgw.example.com",
    "s3_bucket": "example-cache-site",
    "s3_endpoint": "http://radosgw.example.com",
    "s3_region": "default",
}
KEY_LABEL = "s3-credentials-key-1"


def _peer() -> testing.PeerRelation:
    """Return the peer relation, with port 30001 allocated to cache-config relation 1.

    The leader allocates ports in the peer databag and followers only read them, so the
    allocation is preset for both.
    """
    return testing.PeerRelation(
        "content-cache-peers",
        id=100,
        local_app_data={"port-map": json.dumps({"1": 30001}), "next-offset": "2"},
    )


def _key_secret(key: str) -> testing.Secret:
    """Return the application secret holding relation 1's S3 encryption key.

    Args:
        key: The Fernet key.
    """
    return testing.Secret(tracked_content={"encryption-key": key}, owner="app", label=KEY_LABEL)


def _s3_state(
    *, credentials_for: str | None = "example-cache-site", leader: bool = True
) -> tuple[testing.State, testing.Relation]:
    """Build a state with an S3 cache-config relation and its shared key.

    Args:
        credentials_for: The bucket the requirer encrypted its credentials for, or None when
            it has not sent credentials yet.
        leader: Whether the unit is the leader.

    Returns:
        The state and the cache-config relation.
    """
    key = Fernet.generate_key().decode()
    data = dict(S3_DATA)
    if credentials_for:
        data["s3_credentials_encrypted"] = encrypt_s3_credentials(
            key, credentials_for, "AKID", "s3cr3t"
        )
    relation = testing.Relation(
        "cache-config", id=1, remote_app_name="ingress-configurator", remote_app_data=data
    )
    state = testing.State(leader=leader, relations={relation, _peer()}, secrets={_key_secret(key)})
    return state, relation


def test_leader_shares_s3_encryption_key_on_relation_created(
    context: testing.Context[ContentCacheCharm],
):
    """
    arrange: a leader unit.
    act: create a cache-config relation, without any data yet.
    assert: a secret holding a Fernet key is granted to the requirer and its id is published
        straight away.
    """
    relation = testing.Relation("cache-config", id=1, remote_app_name="ingress-configurator")
    state = testing.State(leader=True, relations={relation, _peer()})

    out = context.run(context.on.relation_created(relation), state)

    (secret,) = out.secrets
    assert secret.label == KEY_LABEL
    assert secret.remote_grants == {relation.id: {"ingress-configurator"}}
    assert out.get_relation(relation.id).local_app_data == {"s3_encryption_secret": secret.id}
    content = typing.cast(dict[str, str], secret.tracked_content)
    Fernet(content["encryption-key"].encode())


def test_follower_does_not_share_s3_encryption_key(context: testing.Context[ContentCacheCharm]):
    """
    arrange: a non-leader unit.
    act: create a cache-config relation.
    assert: no secret is created and nothing is published.
    """
    relation = testing.Relation("cache-config", id=1, remote_app_name="ingress-configurator")
    state = testing.State(leader=False, relations={relation, _peer()})

    out = context.run(context.on.relation_created(relation), state)

    assert not out.secrets
    assert not out.get_relation(relation.id).local_app_data


def test_s3_credentials_configure_signed_site(
    context: testing.Context[ContentCacheCharm], mock_nginx_manager: MagicMock
):
    """
    arrange: a requirer sending credentials encrypted with the shared key.
    act: run a relation-changed event.
    assert: the site is configured with the decrypted credentials and the unit is active.
    """
    state, relation = _s3_state()

    out = context.run(context.on.relation_changed(relation), state)

    assert out.unit_status == testing.ActiveStatus()
    (configuration,) = mock_nginx_manager.update_and_load_config.call_args.args[:1]
    _, location = configuration[relation.id]
    assert location.s3.bucket == "example-cache-site"
    assert location.s3.region == "default"
    assert location.s3.access_key == "AKID"
    assert location.s3.secret_key.get_secret_value() == "s3cr3t"


def test_follower_reads_s3_credentials(
    context: testing.Context[ContentCacheCharm], mock_nginx_manager: MagicMock
):
    """
    arrange: a non-leader unit, with the leader's key secret and a requirer sending
        credentials.
    act: run a relation-changed event.
    assert: the follower decrypts the credentials with the application secret.
    """
    state, relation = _s3_state(leader=False)

    context.run(context.on.relation_changed(relation), state)

    (configuration,) = mock_nginx_manager.update_and_load_config.call_args.args[:1]
    assert configuration[relation.id][1].s3.access_key == "AKID"


def test_s3_site_waits_for_credentials(
    context: testing.Context[ContentCacheCharm], mock_nginx_manager: MagicMock
):
    """
    arrange: a requirer setting s3_bucket without credentials yet.
    act: run a relation-changed event.
    assert: the unit waits for the credentials and the site is not configured, so it is never
        served with anonymous backend requests.
    """
    state, relation = _s3_state(credentials_for=None)

    out = context.run(context.on.relation_changed(relation), state)

    assert out.unit_status == testing.WaitingStatus(WAIT_FOR_S3_CREDENTIALS_MESSAGE)
    mock_nginx_manager.update_and_load_config.assert_not_called()


def test_s3_site_waits_while_other_sites_are_served(
    context: testing.Context[ContentCacheCharm], mock_nginx_manager: MagicMock
):
    """
    arrange: a plain site, and an S3 site without credentials yet.
    act: run a config-changed event.
    assert: the plain site is configured, the S3 site is not, and the unit waits.
    """
    state, s3_relation = _s3_state(credentials_for=None)
    plain_relation = testing.Relation(
        "cache-config", id=2, remote_app_name="other", remote_app_data=SAMPLE_INTEGRATION_DATA
    )
    state = testing.State(
        leader=True,
        relations={s3_relation, plain_relation, _peer()},
        secrets=state.secrets,
    )

    out = context.run(context.on.config_changed(), state)

    (configuration,) = mock_nginx_manager.update_and_load_config.call_args.args[:1]
    assert set(configuration) == {plain_relation.id}
    assert out.unit_status == testing.WaitingStatus(WAIT_FOR_S3_CREDENTIALS_MESSAGE)


def test_s3_credentials_for_another_bucket_are_ignored(
    context: testing.Context[ContentCacheCharm], mock_nginx_manager: MagicMock
):
    """
    arrange: a requirer sending credentials encrypted for another bucket.
    act: run a relation-changed event.
    assert: the relation is treated as invalid and the site is not configured.
    """
    state, relation = _s3_state(credentials_for="other-bucket")

    out = context.run(context.on.relation_changed(relation), state)

    assert isinstance(out.unit_status, testing.BlockedStatus)
    mock_nginx_manager.update_and_load_config.assert_not_called()


def test_relation_broken_removes_s3_encryption_key(context: testing.Context[ContentCacheCharm]):
    """
    arrange: the only cache-config relation, with its key shared.
    act: break the relation.
    assert: the key secret is removed and the unit waits for a configuration.
    """
    state, relation = _s3_state()

    out = context.run(context.on.relation_broken(relation), state)

    assert not out.secrets
    assert out.unit_status == testing.BlockedStatus(WAIT_FOR_CONFIG_MESSAGE)
