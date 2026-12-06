from __future__ import annotations
from dataclasses import dataclass, field
from typing import Optional

MAX_BYTES = 65536
CHAIN_ID_MAX = (1 << 64) - 1
DEFAULT_PORTS = {'https': 443, 'http': 80}
SIWE_PHRASE = 'wants you to sign in with your Ethereum account'
HEADER_SUFFIX = ' ' + SIWE_PHRASE + ':'
ABNF_ERROR_CODES = set('empty-message non-lf-line-ending trailing-newline invalid-header invalid-scheme invalid-domain invalid-address missing-blank-line extra-blank-line multiline-statement invalid-statement missing-field invalid-field-order duplicate-field unexpected-line invalid-uri invalid-version invalid-chain-id invalid-nonce invalid-timestamp invalid-request-id invalid-resource'.split())

class InputError(ValueError):
    pass

@dataclass
class Finding:
    severity: str
    code: str
    line: Optional[int]
    message: str

@dataclass
class ParsedAuthority:
    host: str
    normalized_host: str
    host_kind: str
    port: Optional[int] = None
    userinfo: Optional[str] = None

@dataclass
class ParsedOrigin:
    scheme: str
    authority: ParsedAuthority
    raw: str

@dataclass
class ParsedFields:
    scheme: Optional[str] = None
    domain: Optional[str] = None
    domain_host: Optional[str] = None
    domain_port: Optional[int] = None
    address: Optional[str] = None
    statement: Optional[str] = None
    uri: Optional[str] = None
    version: Optional[str] = None
    chain_id: Optional[int] = None
    nonce: Optional[str] = None
    issued_at: Optional[str] = None
    expiration_time: Optional[str] = None
    not_before: Optional[str] = None
    request_id: Optional[str] = None
    resources: Optional[list[str]] = None

@dataclass
class Erc191Info:
    message_byte_length: int
    preimage_byte_length: int
    keccak256: str

@dataclass
class OriginCheckResult:
    status: str
    origin: str
    effective_scheme: Optional[str] = None
    domain_port: Optional[int] = None
    origin_port: Optional[int] = None
    dev_mode: bool = False

@dataclass
class AuditReport:
    source: str
    erc191: Erc191Info
    fields: ParsedFields = field(default_factory=ParsedFields)
    origin_check: Optional[OriginCheckResult] = None
    findings: list[Finding] = field(default_factory=list)
    @property
    def abnf_valid(self) -> bool:
        return not any(f.severity == 'error' and f.code in ABNF_ERROR_CODES for f in self.findings)
    @property
    def status(self) -> str:
        return 'FAIL' if any(f.severity == 'error' for f in self.findings) else 'PASS'
