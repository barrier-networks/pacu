#!/usr/bin/env python3
import argparse

import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError

module_info = {
    'name': 'identitycenter__enum',
    'author': 'Barrier Networks',
    'category': 'ENUM',
    'one_liner': 'Enumerates IAM Identity Center permission sets and who is assigned to them in each account.',
    'description': (
        'Finds the IAM Identity Center instance, then lists its permission sets (managed, customer managed and '
        'inline policies, permissions boundary), the users and groups of its identity store with group '
        'memberships, and every assignment of a user or group to a permission set in an account. Together with '
        'iam__enum_permissions on the AWSReservedSSO_* roles this answers who can use which role. Read-only. '
        'The organization instance only answers in the management account or a delegated administrator account.'
    ),
    'services': ['SSO', 'IdentityStore'],
    'prerequisite_modules': [],
    'external_dependencies': [],
    'arguments_to_autocomplete': ['--regions', '--all-regions'],
}

parser = argparse.ArgumentParser(add_help=False, description=module_info['description'])
parser.add_argument('--regions', required=False, default=None, help=(
    'One or more (comma separated) AWS regions to look for the Identity Center instance in, in the format '
    'us-east-1. Defaults to the session regions.'
))
parser.add_argument('--all-regions', required=False, default=False, action='store_true', help=(
    'Look in every region Identity Center is available in, whatever the session regions are. An instance lives in '
    'one home region, so use this when that region is not known.'
))

ADMIN_POLICY_ARN = 'arn:aws:iam::aws:policy/AdministratorAccess'

# Looking for the instance means asking every candidate region once. A region whose
# endpoint does not answer must cost seconds, not the minutes botocore's default
# timeouts and retries add up to, so the probe gives up fast and does not retry.
PROBE_CONFIG = Config(connect_timeout=3, read_timeout=10, retries={'total_max_attempts': 1})


def paginate(client, operation, key, **kwargs):
    items = []
    for page in client.get_paginator(operation).paginate(**kwargs):
        items += page.get(key, [])
    return items


def attempt(print, label, call, default):
    """Runs one read call. A refusal is printed and replaced by the default, so
    one missing permission does not lose the rest of the enumeration."""
    try:
        return call()
    except ClientError as error:
        print('  {}: {}'.format(label, error.response['Error']['Code']))
    except BotoCoreError as error:
        print('  {}: {}'.format(label, error))
    return default


def probe_client(pacu_main, region):
    conf = pacu_main.get_botocore_conf(region, None, True).merge(PROBE_CONFIG)
    return pacu_main.get_boto_session().client('sso-admin', config=conf)


def find_instances(pacu_main, regions, print):
    instances = []
    for region in regions:
        try:
            client = probe_client(pacu_main, region)
            found = paginate(client, 'list_instances', 'Instances')
        except ClientError as error:
            code = error.response['Error']['Code']
            # A region that is not enabled for the account answers with one of these.
            if code not in ('UnrecognizedClientException', 'InvalidClientTokenId', 'AuthFailure'):
                print('  list_instances in {}: {}'.format(region, code))
            continue
        except BotoCoreError as error:
            # Usually an endpoint that does not answer. Say so: it may be the home region.
            print('  list_instances in {}: {}'.format(region, type(error).__name__))
            continue
        for instance in found:
            instances.append({
                'InstanceArn': instance['InstanceArn'],
                'IdentityStoreId': instance.get('IdentityStoreId'),
                'Name': instance.get('Name'),
                'OwnerAccountId': instance.get('OwnerAccountId'),
                'Region': region,
            })
    return dedupe_instances(pacu_main, instances)


def dedupe_instances(pacu_main, instances):
    """An instance can be listed by more than one region, but only its home region
    answers for its contents. Keeps one entry per instance, in the home region."""
    by_arn = {}
    for instance in instances:
        by_arn.setdefault(instance['InstanceArn'], []).append(instance)
    return [found[0] if len(found) == 1 else home_instance(pacu_main, found) for found in by_arn.values()]


def home_instance(pacu_main, candidates):
    for candidate in candidates:
        try:
            probe_client(pacu_main, candidate['Region']).list_permission_sets(
                InstanceArn=candidate['InstanceArn'], MaxResults=1)
        except ClientError as error:
            # A region that is not the instance's home rejects the request as invalid.
            # Any other refusal (access denied) still comes from a region that knows it.
            if error.response['Error']['Code'] == 'ValidationException':
                continue
        except BotoCoreError:
            continue
        return candidate
    return candidates[0]


def enum_permission_sets(sso, instance_arn, print):
    permission_sets = {}
    arns = attempt(print, 'list_permission_sets', lambda: paginate(
        sso, 'list_permission_sets', 'PermissionSets', InstanceArn=instance_arn), [])
    for arn in arns:
        ids = {'InstanceArn': instance_arn, 'PermissionSetArn': arn}
        detail = attempt(print, 'describe_permission_set', lambda: sso.describe_permission_set(**ids)['PermissionSet'], {})
        inline = attempt(print, 'get_inline_policy_for_permission_set',
                         lambda: sso.get_inline_policy_for_permission_set(**ids).get('InlinePolicy'), None)
        permission_sets[arn] = {
            'Name': detail.get('Name', arn.rsplit('/', 1)[-1]),
            'Description': detail.get('Description'),
            'SessionDuration': detail.get('SessionDuration'),
            'ManagedPolicies': attempt(print, 'list_managed_policies_in_permission_set', lambda: paginate(
                sso, 'list_managed_policies_in_permission_set', 'AttachedManagedPolicies', **ids), []),
            'CustomerManagedPolicies': attempt(print, 'list_customer_managed_policy_references_in_permission_set', lambda: paginate(
                sso, 'list_customer_managed_policy_references_in_permission_set', 'CustomerManagedPolicyReferences', **ids), []),
            'InlinePolicy': inline or None,
            'ProvisionedAccounts': attempt(print, 'list_accounts_for_provisioned_permission_set', lambda: paginate(
                sso, 'list_accounts_for_provisioned_permission_set', 'AccountIds', **ids), []),
        }
    return permission_sets


def enum_identity_store(identitystore, store_id, print):
    users, groups = {}, {}
    for user in attempt(print, 'list_users', lambda: paginate(identitystore, 'list_users', 'Users', IdentityStoreId=store_id), []):
        users[user['UserId']] = {'UserName': user.get('UserName'), 'DisplayName': user.get('DisplayName')}
    for group in attempt(print, 'list_groups', lambda: paginate(identitystore, 'list_groups', 'Groups', IdentityStoreId=store_id), []):
        members = attempt(print, 'list_group_memberships', lambda: paginate(
            identitystore, 'list_group_memberships', 'GroupMemberships', IdentityStoreId=store_id, GroupId=group['GroupId']), [])
        groups[group['GroupId']] = {
            'DisplayName': group.get('DisplayName'),
            'Members': [m['MemberId']['UserId'] for m in members if 'UserId' in m.get('MemberId', {})],
        }
    return users, groups


def enum_assignments(sso, instance_arn, permission_sets, users, groups, print):
    assignments = []
    for arn, permission_set in permission_sets.items():
        for account_id in permission_set['ProvisionedAccounts']:
            found = attempt(print, 'list_account_assignments', lambda: paginate(
                sso, 'list_account_assignments', 'AccountAssignments',
                InstanceArn=instance_arn, AccountId=account_id, PermissionSetArn=arn), [])
            for assignment in found:
                principal_id = assignment['PrincipalId']
                if assignment['PrincipalType'] == 'GROUP':
                    name = groups.get(principal_id, {}).get('DisplayName')
                else:
                    name = users.get(principal_id, {}).get('UserName')
                assignments.append({
                    'AccountId': account_id,
                    'PermissionSetArn': arn,
                    'PermissionSetName': permission_set['Name'],
                    'PrincipalType': assignment['PrincipalType'],
                    'PrincipalId': principal_id,
                    'PrincipalName': name,
                })
    return assignments


def main(args, pacu_main):
    session = pacu_main.get_active_session()
    print = pacu_main.print
    args = parser.parse_args(args)

    if args.regions:
        regions = args.regions.split(',')
    elif args.all_regions:
        regions = boto3.session.Session().get_available_regions('identitystore')
    else:
        regions = pacu_main.get_regions('identitystore')

    data = {'Instances': [], 'PermissionSets': {}, 'Users': {}, 'Groups': {}, 'Assignments': []}

    print('Looking for an Identity Center instance in {} region(s)...'.format(len(regions)))
    data['Instances'] = find_instances(pacu_main, regions, print)
    if not data['Instances']:
        print('  No Identity Center instance found. The organization instance is only visible from the management '
              'account or a delegated administrator account, in its home region.')
        session.update(pacu_main.database, IdentityCenter=data)
        return data

    for instance in data['Instances']:
        print('Enumerating {} in {}...'.format(instance['InstanceArn'], instance['Region']))
        sso = pacu_main.get_boto3_client('sso-admin', instance['Region'])
        permission_sets = enum_permission_sets(sso, instance['InstanceArn'], print)

        users, groups = {}, {}
        if instance['IdentityStoreId']:
            identitystore = pacu_main.get_boto3_client('identitystore', instance['Region'])
            users, groups = enum_identity_store(identitystore, instance['IdentityStoreId'], print)

        data['PermissionSets'].update(permission_sets)
        data['Users'].update(users)
        data['Groups'].update(groups)
        data['Assignments'] += enum_assignments(sso, instance['InstanceArn'], permission_sets, users, groups, print)

    session.update(pacu_main.database, IdentityCenter=data)
    return data


def summary(data, pacu_main):
    if not data['Instances']:
        return 'No Identity Center instance found.'
    admin_sets = {
        arn for arn, permission_set in data['PermissionSets'].items()
        if any(policy.get('Arn') == ADMIN_POLICY_ARN for policy in permission_set['ManagedPolicies'])
    }
    admin = [a for a in data['Assignments'] if a['PermissionSetArn'] in admin_sets]
    direct = [a for a in data['Assignments'] if a['PrincipalType'] == 'USER']
    return '\n'.join([
        '{} Identity Center instance(s)'.format(len(data['Instances'])),
        '{} permission sets, {} with AdministratorAccess'.format(len(data['PermissionSets']), len(admin_sets)),
        '{} users and {} groups in the identity store'.format(len(data['Users']), len(data['Groups'])),
        '{} assignments across {} accounts'.format(len(data['Assignments']), len({a['AccountId'] for a in data['Assignments']})),
        '{} assignments grant AdministratorAccess'.format(len(admin)),
        '{} assignments are made to a user directly instead of through a group'.format(len(direct)),
    ])
