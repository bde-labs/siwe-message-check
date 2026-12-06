from __future__ import annotations
import json
import sys
from dataclasses import asdict
from typing import Callable, Optional, Sequence
from .engine import check_message_bytes
from .model import MAX_BYTES, AuditReport, InputError
from .validators import is_valid_scheme, parse_origin_url, parse_rfc3339

def format_json_report(report: AuditReport) -> str:
    errors = sum(f.severity == 'error' for f in report.findings)
    obj = {'status': report.status, 'abnf_valid': report.abnf_valid, 'source': report.source, 'erc191': asdict(report.erc191), 'fields': asdict(report.fields), 'origin_check': asdict(report.origin_check) if report.origin_check else None, 'summary': {'errors': errors, 'warnings': len(report.findings)-errors}, 'findings': [asdict(f) for f in report.findings]}
    return json.dumps(obj, indent=2) + '\n'

def format_text_report(report: AuditReport) -> str:
    e, f = report.erc191, report.fields
    lines = ['status: '+report.status, 'abnf_valid: '+str(report.abnf_valid).lower(), 'source: '+report.source, 'message_byte_length: '+str(e.message_byte_length), 'preimage_byte_length: '+str(e.preimage_byte_length), 'erc191_keccak256: '+e.keccak256]
    for name in ('domain','address','chain_id'):
        value = getattr(f,name)
        if value is not None: lines.append(name+': '+str(value))
    if report.origin_check:
        o = report.origin_check
        if o.status == 'skipped': lines.append('origin_check: skipped')
        else: lines.append('origin_check: {} (origin={}, effective_scheme={}, domain_port={}, origin_port={}, dev_mode={})'.format(o.status,o.origin,o.effective_scheme,o.domain_port,o.origin_port,str(o.dev_mode).lower()))
    errors = sum(x.severity == 'error' for x in report.findings)
    lines.extend(['errors: '+str(errors), 'warnings: '+str(len(report.findings)-errors)])
    for x in report.findings:
        lines.append('[{}] {} (line {}): {}'.format('ERROR' if x.severity == 'error' else 'WARN',x.code,x.line if x.line is not None else '-',x.message))
    return '\n'.join(lines)+'\n'

def run_cli(argv: Sequence[str], *, reader: Optional[Callable[[str], bytes]] = None, stdin_bytes: Optional[bytes] = None) -> tuple[int, str, str]:
    opts, files, end = {}, [], False
    value_opts = {'--origin','--allowed-schemes','--default-scheme','--at'}
    flags = {'--json','--dev-mode'}
    def usage(message: str) -> tuple[int, str, str]: return 2, '', 'usage error: '+message+'\n'
    i = 0
    while i < len(argv):
        arg = argv[i]
        if not end and arg == '--': end = True
        elif not end and arg in value_opts | flags:
            if arg in opts: return usage('duplicate '+arg)
            if arg in value_opts:
                i += 1
                if i >= len(argv) or argv[i].startswith('--'): return usage('missing value for '+arg)
                opts[arg] = argv[i]
            else: opts[arg] = True
        elif not end and arg.startswith('-') and arg != '-': return usage('unknown option '+arg)
        else: files.append(arg)
        i += 1
    if len(files) != 1 or not files[0]: return usage('expected one FILE')
    for flag in ('--allowed-schemes','--default-scheme','--dev-mode'):
        if flag in opts and '--origin' not in opts: return usage(flag+' requires --origin')
    origin = opts.get('--origin')
    if origin is not None and not parse_origin_url(origin): return usage('invalid --origin')
    schemes = [s.strip().lower() for s in opts.get('--allowed-schemes','https').split(',')]
    if not all(is_valid_scheme(s) for s in schemes): return usage('invalid --allowed-schemes')
    default = opts.get('--default-scheme','https')
    if not is_valid_scheme(default): return usage('invalid --default-scheme')
    at = None
    if '--at' in opts:
        at = parse_rfc3339(opts['--at'])
        if at is None: return usage('invalid --at')
    path = files[0]
    source = '<stdin>' if path == '-' else path
    try:
        if path == '-': raw = stdin_bytes if stdin_bytes is not None else sys.stdin.buffer.read(MAX_BYTES+1)
        elif reader is not None: raw = reader(path)
        else:
            with open(path,'rb') as stream: raw = stream.read(MAX_BYTES+1)
        report = check_message_bytes(raw, source=source, origin=origin, allowed_schemes=schemes, default_scheme=default, dev_mode=bool(opts.get('--dev-mode')), at_timestamp=at)
    except (OSError, InputError) as exc: return 2, '', 'input error: {}: {}\n'.format(source, exc)
    return (0 if report.status == 'PASS' else 1), (format_json_report(report) if '--json' in opts else format_text_report(report)), ''

def main(argv: Optional[Sequence[str]] = None) -> int:
    code, out, err = run_cli(sys.argv[1:] if argv is None else argv)
    sys.stdout.write(out); sys.stderr.write(err)
    return code

if __name__ == '__main__': raise SystemExit(main())
