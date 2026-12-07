from __future__ import annotations
import calendar
import ipaddress
import re
from decimal import Decimal, localcontext
from typing import Optional
from .model import CHAIN_ID_MAX, ParsedAuthority, ParsedOrigin

_UNRES = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~'
_SUB = "!$&'()*+,;="
_PCHAR = _UNRES + _SUB + ':@'

def _allowed(s: str, chars: str) -> bool:
    i = 0
    while i < len(s):
        if s[i] == '%':
            if i+2 >= len(s) or not re.fullmatch(r'[0-9a-fA-F]{2}', s[i+1:i+3]): return False
            i += 3
        elif s[i] in chars: i += 1
        else: return False
    return True

def is_valid_scheme(s: str) -> bool: return bool(re.fullmatch(r'[A-Za-z][A-Za-z0-9+.-]*', s))
def is_valid_address_syntax(s: str) -> bool: return bool(re.fullmatch(r'0x[0-9a-fA-F]{40}', s))
def is_valid_statement(s: str) -> bool: return all(c in _PCHAR + '/?#[] ' for c in s)
def is_valid_pchar_string(s: str) -> bool: return _allowed(s, _PCHAR)
# Enforce positive 64-bit EIP-155 chain IDs (1..2^64-1, no leading zeros) per validator policy.
def is_valid_chain_id(s: str) -> bool: return bool(re.fullmatch(r'[1-9][0-9]*', s)) and len(s) <= 20 and int(s) <= CHAIN_ID_MAX
def is_valid_nonce(s: str) -> bool: return bool(re.fullmatch(r'[A-Za-z0-9]{8,}', s))

def parse_authority(s: str, *, allow_empty_host: bool = False, allow_any_uri_port: bool = False) -> Optional[ParsedAuthority]:
    user = None
    if '@' in s:
        if s.count('@') != 1: return None
        user, s = s.split('@')
        if not _allowed(user, _UNRES + _SUB + ':'): return None
    port = None
    if s.startswith('['):
        end = s.find(']')
        if end < 0: return None
        host, rest = s[1:end], s[end+1:]
        if '%' in host: return None
        try:
            norm = ipaddress.IPv6Address(host).compressed
            kind = 'ipv6'
        except ValueError:
            if not re.fullmatch(r"[vV][0-9A-Fa-f]+\.[A-Za-z0-9\-._~!$&'()*+,;=:]+", host): return None
            norm, kind = host.lower(), 'ipvfuture'
        host = '[' + host + ']'
    else:
        if '[' in s or ']' in s: return None
        host, sep, tail = s.partition(':')
        rest = sep + tail
        if (not host and not allow_empty_host) or not _allowed(host, _UNRES + _SUB): return None
        if host and re.fullmatch(r'[0-9.]+', host) and host.count('.') == 3:
            try: norm, kind = str(ipaddress.IPv4Address(host)), 'ipv4'
            except ValueError: return None
        else: norm, kind = host.lower(), 'reg-name'
    if rest:
        if not rest.startswith(':'): return None
        port_digits = rest[1:]
        if port_digits:
            if allow_any_uri_port:
                # RFC 3986 URI ports can be any decimal digits; syntax-check only to avoid int digit limits.
                if not re.fullmatch(r'[0-9]+', port_digits): return None
            else:
                # SIWE domain authorities and wallet --origin URLs require socket-range ports (0..65535).
                if not re.fullmatch(r'[0-9]{1,5}', port_digits): return None
                port = int(port_digits)
                if port > 65535: return None
        elif not allow_empty_host:
            return None
    return ParsedAuthority(host, norm, kind, port, user)

def is_valid_rfc3986_uri(s: str) -> bool:
    m = re.fullmatch(r'([A-Za-z][A-Za-z0-9+.-]*):(.*)', s, re.DOTALL)
    if not m: return False
    rest = m.group(2)
    if rest.count('#') > 1: return False
    before, sep, frag = rest.partition('#')
    path, qsep, query = before.partition('?')
    if sep and not _allowed(frag, _PCHAR + '/?'): return False
    if qsep and not _allowed(query, _PCHAR + '/?'): return False
    if path.startswith('//'):
        auth, slash, suffix = path[2:].partition('/')
        if not parse_authority(auth, allow_empty_host=True, allow_any_uri_port=True): return False
        path = slash + suffix
    return _allowed(path, _PCHAR + '/')

def parse_origin_url(s: str) -> Optional[ParsedOrigin]:
    m = re.fullmatch(r'([A-Za-z][A-Za-z0-9+.-]*)://([^/?#]+)(/?)', s)
    if not m: return None
    a = parse_authority(m.group(2))
    if not a or a.userinfo is not None: return None
    return ParsedOrigin(m.group(1).lower(), a, s)

def parse_rfc3339(s: str) -> Optional[Decimal]:
    m = re.fullmatch(r'([0-9]{4})-([0-9]{2})-([0-9]{2})[Tt]([0-9]{2}):([0-9]{2}):([0-9]{2})(?:\.([0-9]+))?([Zz]|([+-])([0-9]{2}):([0-9]{2}))', s)
    if not m: return None
    y, mo, d, h, mi, sec = map(int, m.group(1,2,3,4,5,6))
    try:
        if y < 1 or not 1 <= d <= calendar.monthrange(y, mo)[1] or h > 23 or mi > 59 or sec > 60: return None
        oh, om = int(m.group(10) or 0), int(m.group(11) or 0)
        if oh > 23 or om > 59: return None
        offset_minutes = (oh*60+om) * (-1 if m.group(9) == '-' else 1)
        offset = offset_minutes * 60
        if sec == 60:
            if ((h*60 + mi - offset_minutes) % 1440) != (23*60 + 59): return None
            integer = calendar.timegm((y,mo,d,h,mi,59)) - offset + 1
        else:
            integer = calendar.timegm((y,mo,d,h,mi,sec)) - offset
        frac = m.group(7) or ''
        with localcontext() as ctx:
            ctx.prec = max(28, len(frac)+20)
            return Decimal(integer) + (Decimal('0.'+frac) if frac else 0)
    except (ValueError, OverflowError): return None
