from __future__ import annotations
from decimal import Decimal
from typing import Optional, Sequence, Union
from .model import *
from .keccak import erc191_digest, eip55_checksum
from .validators import *

_NAMES = ['URI','Version','Chain ID','Nonce','Issued At','Expiration Time','Not Before','Request ID','Resources']
_ATTR = ['uri','version','chain_id','nonce','issued_at','expiration_time','not_before','request_id','resources']

def _field(line: str) -> Optional[int]:
    for i, name in enumerate(_NAMES):
        if (line == 'Resources:' if i == 8 else line.startswith(name + ': ')):
            return i
    return None

def check_message_bytes(raw_bytes: bytes, *, source: str = '<memory>', origin: Optional[Union[str, ParsedOrigin]] = None, allowed_schemes: Sequence[str] = ('https',), default_scheme: str = 'https', dev_mode: bool = False, at_timestamp: Optional[Union[str, Decimal]] = None) -> AuditReport:
    if len(raw_bytes) > MAX_BYTES or b'\0' in raw_bytes: raise InputError('input too large or contains NUL')
    try: text = raw_bytes.decode('utf-8')
    except UnicodeDecodeError as exc: raise InputError('invalid UTF-8') from exc
    report = AuditReport(source, Erc191Info(*erc191_digest(raw_bytes)))
    f = report.fields
    def add(code: str, message: str, line: Optional[int] = None, severity: str = 'error') -> None:
        report.findings.append(Finding(severity, code, line, message))
    authority = None
    if not text:
        add('empty-message', 'message is empty')
        lines = []
    else:
        if '\r' in text: add('non-lf-line-ending', 'only LF line endings are allowed', text[:text.index('\r')].count('\n')+1)
        if text.endswith('\n'): add('trailing-newline', 'message must not end with a newline', text.count('\n')+1)
        lines = text.replace('\r\n','\n').replace('\r','\n').rstrip('\n').split('\n')
        if not lines[0].endswith(HEADER_SUFFIX): add('invalid-header', 'invalid SIWE header', 1)
        else:
            prefix = lines[0][:-len(HEADER_SUFFIX)]
            if '://' in prefix:
                f.scheme, prefix = prefix.split('://',1)
                if not is_valid_scheme(f.scheme): add('invalid-scheme', 'invalid scheme', 1)
            f.domain = prefix
            authority = parse_authority(prefix)
            if not authority: add('invalid-domain', 'invalid domain authority', 1)
            else:
                f.domain_host, f.domain_port = authority.normalized_host, authority.port
                if authority.userinfo is not None: add('domain-userinfo', 'domain contains userinfo', 1, 'warning')
        f.address = lines[1] if len(lines) > 1 else None
        if not f.address or not is_valid_address_syntax(f.address): add('invalid-address', 'invalid Ethereum address', 2)
        else:
            expected = eip55_checksum(f.address)
            if f.address != expected: add('eip55-checksum-mismatch', 'address {} fails EIP-55 checksum (expected {})'.format(f.address, expected), 2)
        # Parse the optional ERC-4361 statement slot (`LF statement LF`) before scanning for
        # field labels so a statement starting with e.g. `URI: ` or `Version: ` is not misparsed.
        field_search_start = 2
        if len(lines) >= 5 and lines[2] == '' and lines[3] != '' and lines[4] == '':
            field_search_start = 5
        start = next((i for i in range(field_search_start, len(lines)) if _field(lines[i]) is not None), len(lines))
        between = lines[2:start]
        nonempty = [(i,s) for i,s in enumerate(between) if s != '']
        if len(nonempty) == 0:
            if len(between) < 2: add('missing-blank-line', 'ERC-4361 requires two blank lines between address and URI when statement is omitted', 3)
            elif len(between) > 2: add('extra-blank-line', 'too many blank lines before fields', 3)
        elif len(nonempty) > 1: add('multiline-statement', 'statement must be a single line', 3)
        else:
            pos, f.statement = nonempty[0]
            if not is_valid_statement(f.statement): add('invalid-statement', 'invalid statement', pos+3)
            before, after = pos, len(between)-pos-1
            if before < 1 or after < 1: add('missing-blank-line', 'statement requires blank lines before and after', 3)
            elif before > 1 or after > 1: add('extra-blank-line', 'too many blank lines around statement', 3)
        seen, highest, resources = set(), -1, False
        times, positions = {}, {}
        for i in range(start,len(lines)):
            line, number = lines[i], i+1
            idx = _field(line)
            if resources and idx is None:
                if not line.startswith('- ') or not is_valid_rfc3986_uri(line[2:]): add('invalid-resource', 'invalid resource URI', number)
                else: f.resources.append(line[2:])
                continue
            if idx is None:
                add('unexpected-line', 'unexpected line', number); continue
            if idx in seen: add('duplicate-field', 'duplicate ' + _NAMES[idx], number)
            if idx < highest or resources: add('invalid-field-order', 'field is out of order', number)
            highest = max(highest, idx)
            seen.add(idx)
            positions[idx] = number
            if idx == 8:
                resources = True; f.resources = []
                if i == len(lines)-1: add('empty-resources', 'resources list is empty', number, 'warning')
                continue
            val = line[len(_NAMES[idx])+2:]
            setattr(f, _ATTR[idx], val)
            code = None
            if idx == 0 and not is_valid_rfc3986_uri(val): code = 'invalid-uri'
            elif idx == 1 and val != '1': code = 'invalid-version'
            elif idx == 2:
                if not is_valid_chain_id(val): code = 'invalid-chain-id'; f.chain_id = None
                else: f.chain_id = int(val)
            elif idx == 3 and not is_valid_nonce(val): code = 'invalid-nonce'
            elif idx in (4,5,6):
                times[idx] = parse_rfc3339(val)
                if times[idx] is None: code = 'invalid-timestamp'
            elif idx == 7 and not is_valid_pchar_string(val): code = 'invalid-request-id'
            if code: add(code, 'invalid ' + _NAMES[idx], number)
        for idx in range(5):
            if idx not in seen: add('missing-field', 'missing ' + _NAMES[idx])
        iat, exp, nbf = (times.get(i) for i in (4,5,6))
        if exp is not None and iat is not None and exp <= iat: add('invalid-time-window', 'Expiration Time must be after Issued At', positions[5])
        if exp is not None and nbf is not None and nbf >= exp: add('invalid-time-window', 'Not Before must be before Expiration Time', positions[6])
        if isinstance(at_timestamp, str): at_timestamp = parse_rfc3339(at_timestamp)
        if at_timestamp is not None:
            if exp is not None and at_timestamp >= exp: add('message-expired', 'message has expired', positions[5])
            if nbf is not None and at_timestamp < nbf: add('message-not-yet-valid', 'message is not yet valid', positions[6])
            if iat is not None and at_timestamp < iat: add('issued-in-future', 'message was issued in the future', positions[4], 'warning')
    if not report.abnf_valid and SIWE_PHRASE in text:
        add('phishing-lookalike-warning', 'message contains SIWE prompt phrase but fails strict ERC-4361 ABNF conformance; wallets SHOULD warn user', severity='warning')
    if origin is not None:
        o = parse_origin_url(origin) if isinstance(origin, str) else origin
        if o is None: raise ValueError('invalid origin')
        result = OriginCheckResult('skipped', o.raw, dev_mode=dev_mode)
        report.origin_check = result
        if authority:
            scheme = (f.scheme or default_scheme).lower()
            result.effective_scheme = scheme
            dp = authority.port if authority.port is not None else DEFAULT_PORTS.get(scheme)
            op = o.authority.port if o.authority.port is not None else DEFAULT_PORTS.get(o.scheme)
            result.domain_port, result.origin_port = dp, op
            origin_errors = 0
            def issue(code: str, message: str, severity: str) -> None:
                nonlocal origin_errors
                add(code, message, 1, severity)
                if severity == 'error': origin_errors += 1
            sev = 'warning' if dev_mode else 'error'
            if scheme not in [s.lower() for s in allowed_schemes]: issue('origin-scheme-not-allowed', 'message scheme is not allowed', 'error')
            if scheme != o.scheme: issue('origin-scheme-mismatch', 'message scheme does not match origin scheme', sev)
            a, b = authority.normalized_host, o.authority.normalized_host
            if a != b:
                sub = authority.host_kind == o.authority.host_kind == 'reg-name' and (a.endswith('.'+b) or b.endswith('.'+a) or (len(a.split('.')) >= 2 and len(b.split('.')) >= 2 and a.split('.')[-2:] == b.split('.')[-2:]))
                issue('origin-subdomain-mismatch' if sub else 'origin-host-mismatch', 'message host does not match origin host', sev)
            if (dp is not None and dp != op) or (dp is None and o.authority.port is not None): issue('origin-port-mismatch', 'message port {} does not match origin port {}'.format(dp, op), 'warning')
            result.status = 'fail' if origin_errors else 'pass'
    return report
