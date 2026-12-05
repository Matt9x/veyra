"""Explicit host-only admission of ResultMatchV1, without changing old DTOs.

This utility is not a model tool. HostMatcherAdmission comes from the restricted
user/template admission path; caller-supplied model confirmation flags are absent.
Readmission returns a new contract value and never rewrites old specs or DONE.
"""
from dataclasses import dataclass
import hashlib
import json
from .result_match import parse_result_match,MAX_NEEDLES,MAX_NEEDLE_BYTES,MAX_JSON_POINTERS,MAX_POINTER_BYTES,MAX_JSON_VALUE_BYTES

MATCHER_SCHEMA=dict(name='ResultMatchV1',version=1,keys=['stdout_contains','stderr_contains','stdout_json_equals'],
    semantics='strict-utf8-exact-substring-rfc6901-decimal-and',limits=dict(needles=MAX_NEEDLES,needle_bytes=MAX_NEEDLE_BYTES,
        pointers=MAX_JSON_POINTERS,pointer_bytes=MAX_POINTER_BYTES,value_bytes=MAX_JSON_VALUE_BYTES))
def _canonical(value):return json.dumps(value,sort_keys=True,separators=(',',':'),ensure_ascii=False,allow_nan=False)
SCHEMA_HASH=hashlib.sha256(_canonical(MATCHER_SCHEMA).encode()).hexdigest()
MATCHER_POLICY='v0.2-result-match-v1:'+SCHEMA_HASH


class MatcherBindingError(ValueError):
    def __init__(self,code):self.code=code;super().__init__(code)


@dataclass(frozen=True)
class HostMatcherAdmission:
    actor_id:str
    origin:str
    decision_id:str

    def __post_init__(self):
        if self.origin not in ('user','trusted_template') or not all(type(v) is str and v.strip()==v and v for v in (self.actor_id,self.decision_id)):
            raise MatcherBindingError('HOST_ADMISSION_REQUIRED')

    @staticmethod
    def digest(value):return hashlib.sha256(_canonical(value).encode()).hexdigest()


def admit_fresh_matcher(matcher,*,host:HostMatcherAdmission):
    if not isinstance(host,HostMatcherAdmission):raise MatcherBindingError('HOST_ADMISSION_REQUIRED')
    parse_result_match(matcher)
    return dict(schema_version=1,schema_hash=SCHEMA_HASH,policy_version=MATCHER_POLICY,matcher=json.loads(_canonical(matcher)),
        admission=dict(actor_id=host.actor_id,origin=host.origin,decision_id=host.decision_id,matcher_digest=host.digest(matcher)))


def readmit_legacy_matcher(legacy,*,mapped_matcher,host:HostMatcherAdmission,expected_legacy_digest):
    if not isinstance(host,HostMatcherAdmission) or host.origin!='user':raise MatcherBindingError('EXPLICIT_HOST_READMISSION_REQUIRED')
    if not legacy or host.digest(legacy)!=expected_legacy_digest:raise MatcherBindingError('READMISSION_STALE')
    bound=admit_fresh_matcher(mapped_matcher,host=host)
    bound['admission']['legacy_digest']=expected_legacy_digest
    return bound


def resolve_bound_matcher(raw):
    if raw=={}:return parse_result_match({})
    if type(raw) is not dict or set(raw)!={'schema_version','schema_hash','policy_version','matcher','admission'}:
        raise MatcherBindingError('READMIT_REQUIRED')
    if type(raw['schema_version']) is not int or raw['schema_version']!=1 or raw['schema_hash']!=SCHEMA_HASH:
        raise MatcherBindingError('SCHEMA_MISMATCH')
    if raw['policy_version']!=MATCHER_POLICY:raise MatcherBindingError('POLICY_MISMATCH')
    admission=raw['admission']
    if type(admission) is not dict or set(admission)-{'actor_id','origin','decision_id','matcher_digest','legacy_digest'}:
        raise MatcherBindingError('ADMISSION_INVALID')
    try:host=HostMatcherAdmission(actor_id=admission['actor_id'],origin=admission['origin'],decision_id=admission['decision_id'])
    except (KeyError,TypeError,ValueError) as exc:raise MatcherBindingError('ADMISSION_INVALID') from exc
    if admission.get('matcher_digest')!=host.digest(raw['matcher']):raise MatcherBindingError('ADMISSION_STALE')
    return parse_result_match(raw['matcher'])
