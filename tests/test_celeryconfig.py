from polyswarm_engine.celeryconfig import CeleryConfig


def test_heartbeat_enabled_by_default(monkeypatch):
    monkeypatch.delenv('PSENGINE_BROKER_HEARTBEAT', raising=False)
    assert CeleryConfig().broker_heartbeat == 60


def test_heartbeat_from_env(monkeypatch):
    monkeypatch.setenv('PSENGINE_BROKER_HEARTBEAT', '0')
    assert CeleryConfig().broker_heartbeat == 0


def test_connection_name(monkeypatch):
    monkeypatch.setenv('PSENGINE_CONNECTION_NAME', 'engines-xvirus-deploy-abc')
    options = CeleryConfig().broker_transport_options
    assert options['client_properties'] == {'connection_name': 'engines-xvirus-deploy-abc'}


def test_lost_worker_requeues():
    config = CeleryConfig()
    assert config.task_acks_late
    assert config.task_reject_on_worker_lost
