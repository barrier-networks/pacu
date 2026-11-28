from moto import mock_aws

from pacu import Main
from pacu.core.models import PacuSession
from pacu.modules.iam__enum_permissions import main as module


def test_all_users_with_no_iam_users_does_not_refetch(pacu: Main, active_session: PacuSession, monkeypatch):
    """An account with no IAM users has an empty list, not missing data: the
    module must not ask to run the prerequisite again, and must not fail."""
    active_session.update(pacu.database, IAM={'Users': [], 'Roles': []})

    def refetch(*args, **kwargs):
        raise AssertionError('fetch_data was called for data that is already there')

    monkeypatch.setattr(pacu, 'fetch_data', refetch)
    printed = []
    monkeypatch.setattr(pacu, 'print', lambda *a, **k: printed.append(' '.join(str(x) for x in a)))

    with mock_aws():
        module.main(['--all-users', '--all-roles'], pacu)

    assert not any('FAILURE' in line for line in printed)
