"""Secret-free configuration status; this is not an end-to-end protection probe."""
import re


MODULE = re.compile(r'^[a-z][a-z0-9-]*[0-9]+$')


def protection_status(config, environment, query_idp):
    identity = config.get('idp_module') if isinstance(config, dict) else None
    configured = isinstance(identity, str) and MODULE.fullmatch(identity) is not None
    base = {'configured': configured, 'authentication_source': 'unknown',
            'idp_module': identity if configured else None, 'idp_adapter_state': 'unknown',
            'local_event_producer': False, 'coverage_verified': False,
            'warning_codes': ['unconfigured']}
    if not configured:
        return base
    if (not isinstance(environment, dict) or environment.get('SSO_ENABLED') != 'true'
            or environment.get('SSO_ONLY') != 'true'):
        base['warning_codes'] = ['sso_only_not_confirmed']
        return base
    state = 'unknown'
    try:
        status = query_idp(identity)
        if isinstance(status, dict) and type(status.get('enabled')) is bool:
            state = 'enabled' if status['enabled'] else 'disabled'
    except Exception:
        # Task errors can contain credentials. Status must never format them.
        pass
    return {'configured': True, 'authentication_source': 'idp', 'idp_module': identity,
            'idp_adapter_state': state,
            'local_event_producer': False, 'coverage_verified': False,
            'warning_codes': ['idp_adapter_unavailable'] if state == 'unknown' else []}
