from __future__ import annotations
import hashlib
import json
import unittest
from pathlib import Path
from siwe_message_check.cli import run_cli
from siwe_message_check.engine import check_message_bytes
from siwe_message_check.keccak import keccak256, eip55_checksum, erc191_digest
from siwe_message_check.validators import parse_rfc3339

SAMPLES = Path(__file__).resolve().parent.parent / 'samples'
BASE = (SAMPLES / 'valid-minimal.txt').read_bytes()
STANDARD = (SAMPLES / 'valid-standard.txt').read_bytes()
PORT = (SAMPLES / 'valid-with-port.txt').read_bytes()

def codes(report): return [f.code for f in report.findings]
def change(raw, old, new): return raw.replace(old.encode(),new.encode())

class SiweTests(unittest.TestCase):
    def check_code(self, raw, code, **kwargs):
        r = check_message_bytes(raw, **kwargs)
        self.assertIn(code, codes(r))
        return r
    def test_keccak256_and_eip55_vectors_distinct_from_nist_sha3(self):
        self.assertEqual(keccak256(b'').hex(),'c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470')
        self.assertEqual(keccak256(b'abc').hex(),'4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45')
        self.assertNotEqual(keccak256(b''),hashlib.sha3_256(b'').digest())
        # Cross-checked with the independent nettle Keccak permutation.
        self.assertEqual(keccak256(b'a'*135).hex(), '34367dc248bbd832f4e3e69dfaac2f92638bd0bbd18f2912ba4ef454919cf446')
        for a in ('0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed','0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2'): self.assertEqual(eip55_checksum(a.lower()),a)
    def test_erc191_digest_ascii_and_multibyte_utf8(self):
        self.assertEqual(erc191_digest(b'hello'),(5,32,'0x50b2c43fd39106bafbba0da34fc430e1f91e3c96ea2acee2bc34119f92b37750'))
        self.assertEqual(erc191_digest('é'.encode())[:2],(2,29))
        self.assertEqual(erc191_digest(b'a'*106), (106, 135, '0x345544bd4621c459551fb0bc9edca6e087a3211279c4472780561e3f65331e3c'))
    def test_valid_standard_message_passes(self):
        r=check_message_bytes(STANDARD); self.assertEqual(r.status,'PASS'); self.assertTrue(r.abnf_valid); self.assertEqual(r.erc191.keccak256,'0xc84148344eb461be363f0b49a7c73bb603f78113b25c2fc4624873716fce2daa')
    def test_valid_minimal_without_statement_passes(self):
        r=check_message_bytes(BASE); self.assertEqual(r.status,'PASS'); self.assertIsNone(r.fields.statement)
    def test_valid_optional_fields_empty_request_id_ipv6_and_empty_resources(self):
        raw=change(BASE,'https://example.com wants','https://[2001:db8::1]:8443 wants')+b'\nExpiration Time: 2026-06-01T13:00:00Z\nNot Before: 2026-06-01T12:05:00Z\nRequest ID: \nResources:'
        r=self.check_code(raw,'empty-resources'); self.assertEqual(r.status,'PASS')
    def test_empty_message_fails(self):
        r=self.check_code(b'','empty-message'); self.assertFalse(r.abnf_valid); self.assertEqual(r.erc191.preimage_byte_length,27); self.assertNotIn('phishing-lookalike-warning',codes(r))
    def test_crlf_and_bare_cr_rejected_with_phishing_warning(self):
        for raw in (BASE.replace(b'\n',b'\r\n'), BASE.replace(b'\n',b'\r')):
            r=self.check_code(raw,'non-lf-line-ending'); self.assertIn('phishing-lookalike-warning',codes(r))
    def test_trailing_newline_rejected_with_phishing_warning(self):
        r=self.check_code(BASE+b'\n','trailing-newline'); self.assertIn('phishing-lookalike-warning',codes(r))
    def test_invalid_header_scheme_domain_and_userinfo_warning(self):
        for old,new,code in [('wants you','Wants you','invalid-header'),('https://example.com','1http://example.com','invalid-scheme'),('https://example.com wants','https:// wants','invalid-domain'),('https://example.com wants','https://example.com:99999 wants','invalid-domain'),('https://example.com wants','https://example.com: wants','invalid-domain'),('https://example.com wants','https://user@localhost wants','domain-userinfo')]: self.check_code(change(BASE,old,new),code)
    def test_invalid_address_and_eip55_mismatch(self):
        addr='0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed'
        for invalid in ('0X'+addr[2:], addr[:-1]):
            r=self.check_code(change(BASE,addr,invalid),'invalid-address'); self.assertFalse(r.abnf_valid); self.assertEqual(r.status,'FAIL')
        for invalid in (addr.lower(), '0x5AAeb6053F3E94C9b9A09f33669435E7Ef1BeAed'):
            r=self.check_code(change(BASE,addr,invalid),'eip55-checksum-mismatch'); self.assertTrue(r.abnf_valid); self.assertEqual(r.status,'FAIL'); self.assertNotIn('phishing-lookalike-warning',codes(r))
            self.assertIn(addr, next(f.message for f in r.findings if f.code == 'eip55-checksum-mismatch'))
    def test_blank_line_trap_variations(self):
        for replacement,code in [('\n\nURI','missing-blank-line'),('\n\n\n\nURI','extra-blank-line'),('\ntext\n\nURI','missing-blank-line'),('\n\ntext\nURI','missing-blank-line'),('\n\n\ntext\n\nURI','extra-blank-line'),('\n\na\nb\n\nURI','multiline-statement')]: self.check_code(change(BASE,'\n\n\nURI',replacement),code)
    def test_statement_allowlist_and_spaces_only_statement(self):
        self.assertEqual(check_message_bytes(change(BASE,'\n\n\nURI','\n\n   \n\nURI')).status,'PASS')
        for c in ('"','\\','%','<','>','\t','é'): self.check_code(change(BASE,'\n\n\nURI','\n\n'+c+'\n\nURI'),'invalid-statement')
        for stmt in ('URI: I accept the terms', 'Version: 1', 'Resources:', 'URI: https://example.com/login'):
            r = check_message_bytes(change(BASE, '\n\n\nURI', '\n\n' + stmt + '\n\nURI'))
            self.assertEqual((r.status, r.abnf_valid, r.fields.statement, r.findings), ('PASS', True, stmt, []))
        r_extra = self.check_code(change(BASE, '\n\n\nURI', '\n\nURI: I accept\n\n\nURI'), 'extra-blank-line')
        self.assertEqual(r_extra.fields.statement, 'URI: I accept')
        r_bad_char = self.check_code(change(BASE, '\n\n\nURI', '\n\nURI: "bad"\n\nURI'), 'invalid-statement')
        self.assertEqual(r_bad_char.fields.statement, 'URI: "bad"')
    def test_required_field_syntax_uri_version_chain_id_nonce(self):
        long_port_uri = 'https://example.com:' + ('9' * 5000) + '/login'
        for uri in ('file:///tmp/session', 'file:///', 'https://example.com:/login', 'https://example.com:65536/login', long_port_uri):
            r = check_message_bytes(change(BASE, 'https://example.com/login', uri))
            self.assertEqual((r.status, r.abnf_valid, r.findings), ('PASS', True, []))
        r_res = check_message_bytes(BASE + ('\nResources:\n- ' + long_port_uri).encode())
        self.assertEqual((r_res.status, r_res.abnf_valid, r_res.findings), ('PASS', True, []))
        self.assertEqual(r_res.fields.resources, [long_port_uri])
        for old,new,code in [('https://example.com/login','https://example.com/%ZZ','invalid-uri'),('https://example.com/login','relative','invalid-uri'),('Version: 1','Version: 2','invalid-version'),('Chain ID: 10','Chain ID: 0','invalid-chain-id'),('Chain ID: 10','Chain ID: 01','invalid-chain-id'),('Chain ID: 10','Chain ID: 18446744073709551616','invalid-chain-id'),('Nonce: AbCd1234','Nonce: abc-def','invalid-nonce'),('Nonce: AbCd1234','Nonce: abcdefg','invalid-nonce')]: self.check_code(change(BASE,old,new),code)
    def test_rfc3339_timestamps_valid_and_invalid_calendar_and_offsets(self):
        for s in ('2026-06-01t12:00:00z','2026-06-01T12:00:00-00:00','2026-06-01T12:00:00.123456789+05:30','2016-12-31T23:59:60Z','2016-12-31T15:59:60-08:00'): self.assertIsNotNone(parse_rfc3339(s))
        self.assertEqual(check_message_bytes(change(BASE,'2026-06-01T12:00:00Z','2016-12-31T23:59:60Z')).status,'PASS')
        for s in ('2021-02-29T00:00:00Z','2026-04-31T00:00:00Z','2026-01-01T00:00:60Z','2026-01-01T00:00:00+24:00'): self.check_code(change(BASE,'2026-06-01T12:00:00Z',s),'invalid-timestamp')
    def test_request_id_and_resources_validation(self):
        r_empty_auth = check_message_bytes(BASE + b'\nResources:\n- file:///tmp/session')
        self.assertEqual((r_empty_auth.status, r_empty_auth.abnf_valid, r_empty_auth.findings), ('PASS', True, []))
        self.assertEqual(r_empty_auth.fields.resources, ['file:///tmp/session'])
        for suffix,code in [('\nRequest ID: a b','invalid-request-id'),('\nRequest ID: a/b','invalid-request-id'),('\nRequest ID: %ZZ','invalid-request-id'),('\nRequest ID:','unexpected-line'),('\nResources: ','unexpected-line'),('\nResources:\nno','invalid-resource'),('\nResources:\n- invalid','invalid-resource')]:
            r=self.check_code(BASE+suffix.encode(),code)
            if code=='invalid-resource': self.assertNotIn('empty-resources',codes(r))
    def test_field_order_duplicate_and_missing_required_fields(self):
        self.check_code(change(BASE,'URI: https://example.com/login\nVersion: 1','Version: 1\nURI: https://example.com/login'),'invalid-field-order')
        self.check_code(BASE+b'\nResources:\nNonce: abcdefgh','invalid-field-order')
        self.check_code(BASE+b'\nNonce: abcdefgh','duplicate-field')
        self.check_code(change(BASE,'Nonce: AbCd1234\n',''),'missing-field')
    def test_temporal_window_inversions(self):
        r=self.check_code(BASE+b'\nExpiration Time: 2026-06-01T12:00:00Z','invalid-time-window'); self.assertTrue(r.abnf_valid)
        self.check_code(BASE+b'\nExpiration Time: 2026-06-01T13:00:00Z\nNot Before: 2026-06-01T14:00:00+01:00','invalid-time-window')
    def test_at_active_session_evaluation(self):
        for at,code in [('2026-06-01T12:01:00Z','message-not-yet-valid'),('2026-06-01T13:00:00Z','message-expired'),('2026-06-01T13:00:01Z','message-expired')]:
            r=self.check_code(PORT,code,at_timestamp=at)
            self.assertEqual((r.status, r.abnf_valid), ('FAIL', True))
            exit_code,_,_=run_cli(['--at',at,'-'],stdin_bytes=PORT); self.assertEqual(exit_code,1)
        self.check_code(PORT,'issued-in-future',at_timestamp='2026-06-01T11:00:00Z')
        r=self.check_code(BASE,'issued-in-future',at_timestamp='2026-06-01T11:00:00Z')
        self.assertEqual(r.status,'PASS'); self.assertEqual(codes(r),['issued-in-future'])
        code,_,_=run_cli(['--at','2026-06-01T11:00:00Z','-'],stdin_bytes=BASE); self.assertEqual(code,0)
        self.assertEqual(check_message_bytes(PORT,at_timestamp='2026-06-01T12:30:00Z').findings,[])
    def test_phishing_warning_trigger_boundaries(self):
        self.check_code(BASE+b'\n','phishing-lookalike-warning')
        self.assertNotIn('phishing-lookalike-warning',codes(check_message_bytes(b'bad')))
        for r in (check_message_bytes(change(BASE,'0x5aA','0x5aa')),check_message_bytes(BASE+b'\nExpiration Time: 2020-01-01T00:00:00Z'),check_message_bytes(BASE,origin='https://evil.test'),check_message_bytes(PORT,at_timestamp='2027-01-01T00:00:00Z')): self.assertNotIn('phishing-lookalike-warning',codes(r))
    def test_origin_pass_implicit_explicit_and_ipv6_canonicalization(self):
        self.assertEqual(check_message_bytes(BASE,origin='https://EXAMPLE.COM').origin_check.status,'pass')
        self.assertEqual(check_message_bytes(change(BASE,'https://example.com wants','https://[2001:db8::1] wants'),origin='https://[2001:0db8::1]').status,'PASS')
    def test_origin_step2_disallowed_scheme_rejected_even_in_dev_mode(self):
        r=self.check_code(change(BASE,'https://example.com wants','http://example.com wants'),'origin-scheme-not-allowed',origin='http://example.com',dev_mode=True); self.assertEqual(r.status,'FAIL')
    def test_origin_step3_scheme_mismatch_error_and_dev_mode_warning(self):
        raw=change(BASE,'https://example.com wants','http://example.com wants')
        for dev in (False,True):
            r=self.check_code(raw,'origin-scheme-mismatch',origin='https://example.com',allowed_schemes=('http','https'),dev_mode=dev); self.assertEqual(r.status,'PASS' if dev else 'FAIL'); self.assertIn('origin-port-mismatch',codes(r))
    def test_origin_step4_host_mismatch_error_and_dev_mode_warning(self):
        for host in ('evil.test','localhost','127.0.0.1'):
            for dev in (False,True): self.assertEqual(self.check_code(BASE,'origin-host-mismatch',origin='https://'+host,dev_mode=dev).status,'PASS' if dev else 'FAIL')
    def test_origin_step5_subdomain_mismatch_error_and_dev_mode_warning(self):
        for domain,host in [('app.example.com','example.com'),('a.example.com','b.example.com')]:
            for dev in (False,True): self.assertEqual(self.check_code(change(BASE,'https://example.com wants','https://'+domain+' wants'),'origin-subdomain-mismatch',origin='https://'+host,dev_mode=dev).status,'PASS' if dev else 'FAIL')
    def test_origin_steps6_to_8_port_mismatch_warnings_and_custom_scheme(self):
        self.check_code(BASE,'origin-port-mismatch',origin='https://example.com:3388')
        raw=change(BASE,'https://example.com wants','http://example.com wants'); self.assertEqual(check_message_bytes(raw,origin='http://example.com:80',allowed_schemes=('http',)).findings,[])
        self.check_code(change(BASE,'https://example.com wants','example.com wants'),'origin-port-mismatch',origin='custom://example.com:9000',allowed_schemes=('custom',),default_scheme='custom')
    def test_origin_skipped_when_domain_unparseable(self):
        r=check_message_bytes(change(BASE,'wants you','Wants you'),origin='https://example.com'); self.assertEqual(r.origin_check.status,'skipped'); self.assertEqual(r.status,'FAIL')
    def test_cli_usage_errors_and_missing_required_options(self):
        cases=[[],['a','b'],[''],['--bad','a'],['--json','--json','a'],['--dev-mode','--dev-mode','a'],['--origin','x','--origin','x','a'],['--allowed-schemes','https','a'],['--default-scheme','https','a'],['--dev-mode','a'],['--origin','https://example.com/path','a'],['--origin','https://user@localhost','a'],['--origin','https://example.com:99999','a'],['--origin'],['--at','bad','a']]
        for flag in ('--allowed-schemes','--default-scheme','--at'): cases += [[flag],[flag,'x',flag,'x','a']]
        cases += [['--origin', 'https://example.com?query', 'a'], ['--origin', 'https://example.com#fragment', 'a'], ['--origin', 'file:///tmp/session', 'a'], ['--origin', 'https://', 'a']]
        for value in ('', ',https', 'https,', 'https,,http', '1http', 'http scheme'):
            cases.append(['--origin', 'https://example.com', '--allowed-schemes', value, 'a'])
        for value in ('', '1https', 'https://', 'http scheme'):
            cases.append(['--origin', 'https://example.com', '--default-scheme', value, 'a'])
        for args in cases:
            code,out,err=run_cli(args); self.assertEqual((code,out),(2,''),args); self.assertTrue(err.startswith('usage error:'),args)
        self.assertEqual(run_cli(['--','-literal.txt'],reader=lambda p: BASE)[0],0)
    def test_cli_input_errors_unreadable_oversized_nul_bad_utf8(self):
        for raw in (b'x'*65537,b'\0',b'\xff'):
            code,out,err=run_cli(['--json','-'],stdin_bytes=raw); self.assertEqual((code,out),(2,'')); self.assertTrue(err.startswith('input error:'))
        self.assertEqual(run_cli(['missing-file'])[0],2)
    def test_cli_stdin_and_json_schema_contract(self):
        code,out,err=run_cli(['--json','--origin','https://example.com','-'],stdin_bytes=BASE); self.assertEqual((code,err),(0,'')); obj=json.loads(out)
        self.assertEqual(set(obj),{'status','abnf_valid','source','erc191','fields','origin_check','summary','findings'}); self.assertEqual(obj['source'],'<stdin>'); self.assertEqual(set(obj['erc191']),{'message_byte_length','preimage_byte_length','keccak256'}); self.assertEqual(set(obj['summary']),{'errors','warnings'})
        self.assertEqual(set(obj['fields']), {'scheme','domain','domain_host','domain_port','address','statement','uri','version','chain_id','nonce','issued_at','expiration_time','not_before','request_id','resources'})
        self.assertEqual(set(obj['origin_check']), {'status','origin','effective_scheme','domain_port','origin_port','dev_mode'})
        self.assertEqual(obj['findings'], [])
        code, out, err = run_cli(['--json', '--origin', 'https://evil.test', '-'], stdin_bytes=BASE)
        self.assertEqual((code, err), (1, ''))
        finding = json.loads(out)['findings'][0]
        self.assertEqual(set(finding), {'severity','code','line','message'})
        self.assertEqual(finding['code'], 'origin-host-mismatch')
    def test_bundled_samples_exact_outputs_and_digests(self):
        for name,status,digest in [('valid-standard.txt',0,'c84148344eb461be363f0b49a7c73bb603f78113b25c2fc4624873716fce2daa'),('valid-minimal.txt',0,'6a686d46f55d9bdf20658ea2258fcb73dfd6c0836c1a390bd843cc7a93ee9fe2'),('valid-with-port.txt',0,'c45b5db444e5dce613f7b6a8fa740f8b9bb1935a34ab74a5a56dc08497fda3f0'),('failing-phishing.txt',1,'0eafdb32e88d4362402bf3c72aad5847faf16d7db76deafc0272670479ceb35a')]:
            raw=(SAMPLES/name).read_bytes(); self.assertFalse(raw.endswith(b'\n')); code,out,_=run_cli(['--json',str(SAMPLES/name)]); self.assertEqual(code,status); obj=json.loads(out); self.assertEqual(obj['erc191']['keccak256'],'0x'+digest)
            expected = ['eip55-checksum-mismatch', 'missing-blank-line', 'invalid-time-window', 'phishing-lookalike-warning'] if status else []
            self.assertEqual([f['code'] for f in obj['findings']], expected)
