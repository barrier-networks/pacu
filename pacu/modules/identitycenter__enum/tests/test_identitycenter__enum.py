import boto3
import pytest
from moto import mock_aws

from pacu import Main
from pacu.core.models import PacuSession
from pacu.modules.identitycenter__enum import main as module

REGION = 'eu-west-2'
ACCOUNT = '123456789012'  # moto's own account: it reports provisioning only there
ADMIN = 'arn:aws:iam::aws:policy/AdministratorAccess'


@pytest.fixture
def identity_center():
    with mock_aws():
        sso = boto3.client('sso-admin', region_name=REGION)
        instance = sso.list_instances()['Instances'][0]
        store = boto3.client('identitystore', region_name=REGION)
        store_id = instance['IdentityStoreId']

        user = store.create_user(IdentityStoreId=store_id, UserName='alice', DisplayName='Alice',
                                 Name={'GivenName': 'Alice', 'FamilyName': 'Example'})['UserId']
        group = store.create_group(IdentityStoreId=store_id, DisplayName='platform')['GroupId']
        store.create_group_membership(IdentityStoreId=store_id, GroupId=group, MemberId={'UserId': user})

        ids = {'InstanceArn': instance['InstanceArn']}
        admin = sso.create_permission_set(Name='Admin', **ids)['PermissionSet']['PermissionSetArn']
        sso.attach_managed_policy_to_permission_set(PermissionSetArn=admin, ManagedPolicyArn=ADMIN, **ids)
        reader = sso.create_permission_set(Name='Reader', **ids)['PermissionSet']['PermissionSetArn']
        sso.put_inline_policy_to_permission_set(PermissionSetArn=reader, InlinePolicy='{"Version":"2012-10-17","Statement":[]}', **ids)

        target = {'TargetId': ACCOUNT, 'TargetType': 'AWS_ACCOUNT'}
        sso.create_account_assignment(PermissionSetArn=admin, PrincipalType='GROUP', PrincipalId=group, **target, **ids)
        sso.create_account_assignment(PermissionSetArn=reader, PrincipalType='USER', PrincipalId=user, **target, **ids)
        # AWS provisions a permission set to an account when it is first assigned there. moto does not, so do it.
        for arn in (admin, reader):
            sso.provision_permission_set(PermissionSetArn=arn, TargetType='AWS_ACCOUNT', TargetId=ACCOUNT, **ids)
        yield {'user': user, 'group': group, 'admin': admin, 'reader': reader}


def test_enumerates_permission_sets_and_assignments(pacu: Main, active_session: PacuSession, identity_center):
    data = module.main(['--regions', REGION], pacu)

    assert len(data['Instances']) == 1 and data['Instances'][0]['Region'] == REGION
    assert {p['Name'] for p in data['PermissionSets'].values()} == {'Admin', 'Reader'}
    assert [p['Arn'] for p in data['PermissionSets'][identity_center['admin']]['ManagedPolicies']] == [ADMIN]
    assert data['PermissionSets'][identity_center['reader']]['InlinePolicy']
    assert data['Users'][identity_center['user']]['UserName'] == 'alice'
    assert data['Groups'][identity_center['group']] == {'DisplayName': 'platform', 'Members': [identity_center['user']]}

    by_set = {a['PermissionSetName']: a for a in data['Assignments']}
    assert by_set['Admin']['PrincipalType'] == 'GROUP' and by_set['Admin']['PrincipalName'] == 'platform'
    assert by_set['Reader']['PrincipalType'] == 'USER' and by_set['Reader']['PrincipalName'] == 'alice'
    assert {a['AccountId'] for a in data['Assignments']} == {ACCOUNT}

    # The enumeration is kept in the session for other modules and the data command.
    assert active_session.IdentityCenter['Assignments'] == data['Assignments']

    text = module.summary(data, pacu)
    assert '2 permission sets, 1 with AdministratorAccess' in text
    assert '1 assignments grant AdministratorAccess' in text
    assert '1 assignments are made to a user directly' in text


def test_reports_no_instance(pacu: Main, active_session: PacuSession, monkeypatch):
    monkeypatch.setattr(module, 'find_instances', lambda *_: [])
    with mock_aws():
        data = module.main(['--regions', REGION], pacu)
    assert data['Instances'] == [] and data['Assignments'] == []
    assert module.summary(data, pacu) == 'No Identity Center instance found.'


def test_refused_call_does_not_lose_the_rest():
    lines = []
    assert module.attempt(lines.append, 'list_users', lambda: [1], []) == [1]

    def refuse():
        from botocore.exceptions import ClientError
        raise ClientError({'Error': {'Code': 'AccessDeniedException', 'Message': 'no'}}, 'ListUsers')

    assert module.attempt(lines.append, 'list_users', refuse, []) == []
    assert lines == ['  list_users: AccessDeniedException']


def test_probe_gives_up_fast_on_a_region_that_does_not_answer(pacu: Main, active_session: PacuSession):
    with mock_aws():
        conf = module.probe_client(pacu, REGION).meta.config
    assert conf.connect_timeout == 3 and conf.read_timeout == 10
    assert conf.retries['total_max_attempts'] == 1
    assert conf.region_name == REGION


def test_unreachable_region_is_reported_and_skipped(pacu: Main, active_session: PacuSession, monkeypatch):
    from botocore.exceptions import ConnectTimeoutError

    def unreachable(pacu_main, region):
        raise ConnectTimeoutError(endpoint_url='https://sso.{}.amazonaws.com'.format(region))

    monkeypatch.setattr(module, 'probe_client', unreachable)
    lines = []
    assert module.find_instances(pacu, ['me-south-1'], lines.append) == []
    assert lines == ['  list_instances in me-south-1: ConnectTimeoutError']


def test_instance_listed_by_two_regions_is_kept_once_in_its_home_region(pacu: Main, active_session: PacuSession, monkeypatch):
    from botocore.exceptions import ClientError

    class Client:
        def __init__(self, region):
            self.region = region

        def list_permission_sets(self, **kwargs):
            if self.region != 'eu-west-2':
                raise ClientError({'Error': {'Code': 'ValidationException', 'Message': 'no'}}, 'ListPermissionSets')
            return {'PermissionSets': []}

    monkeypatch.setattr(module, 'probe_client', lambda pacu_main, region: Client(region))
    arn = 'arn:aws:sso:::instance/ssoins-1'
    listed = [{'InstanceArn': arn, 'Region': 'us-west-2'}, {'InstanceArn': arn, 'Region': 'eu-west-2'},
              {'InstanceArn': 'arn:aws:sso:::instance/ssoins-2', 'Region': 'us-east-1'}]
    kept = module.dedupe_instances(pacu, listed)
    assert [(i['InstanceArn'][-1], i['Region']) for i in kept] == [('1', 'eu-west-2'), ('2', 'us-east-1')]
