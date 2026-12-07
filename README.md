# siwe-message-check

Validate Sign-In with Ethereum messages and check their binding to a wallet request origin offline.

[![Checks](https://github.com/bde-labs/siwe-message-check/actions/workflows/checks.yml/badge.svg)](https://github.com/bde-labs/siwe-message-check/actions/workflows/checks.yml)
![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue)
![Zero dependencies](https://img.shields.io/badge/dependencies-zero-brightgreen)
![MIT](https://img.shields.io/badge/license-MIT-blue)

## Quickstart

From a checkout containing the samples:

```sh
uvx --from git+https://github.com/bde-labs/siwe-message-check siwe-message-check samples/valid-standard.txt
pipx install git+https://github.com/bde-labs/siwe-message-check
python3 -B -m siwe_message_check samples/valid-standard.txt
```

```sh
python3 -B -m siwe_message_check --origin https://example.com samples/valid-standard.txt
```

```text
status: PASS
abnf_valid: true
source: samples/valid-standard.txt
message_byte_length: 395
preimage_byte_length: 424
erc191_keccak256: 0xc84148344eb461be363f0b49a7c73bb603f78113b25c2fc4624873716fce2daa
domain: example.com
address: 0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2
chain_id: 1
origin_check: pass (origin=https://example.com, effective_scheme=https, domain_port=443, origin_port=443, dev_mode=false)
errors: 0
warnings: 0
```

```sh
python3 -B -m siwe_message_check samples/failing-phishing.txt
```

```text
status: FAIL
abnf_valid: false
source: samples/failing-phishing.txt
message_byte_length: 244
preimage_byte_length: 273
erc191_keccak256: 0x0eafdb32e88d4362402bf3c72aad5847faf16d7db76deafc0272670479ceb35a
domain: example.com
address: 0xc02aaa39b223fe8d0a0e5c4f27ead9083c756cc2
chain_id: 1
errors: 3
warnings: 1
[ERROR] eip55-checksum-mismatch (line 2): address 0xc02aaa39b223fe8d0a0e5c4f27ead9083c756cc2 fails EIP-55 checksum (expected 0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2)
[ERROR] missing-blank-line (line 3): ERC-4361 requires two blank lines between address and URI when statement is omitted
[ERROR] invalid-time-window (line 9): Expiration Time must be after Issued At
[WARN] phishing-lookalike-warning (line -): message contains SIWE prompt phrase but fails strict ERC-4361 ABNF conformance; wallets SHOULD warn user
```

Messages must have no trailing newline. Use `printf` rather than `echo` when creating them. Use `-` to read standard input, `--json` for machine-readable output, and `--at` with an RFC 3339 timestamp to check a session at a particular instant. Exit codes are 0 for pass, 1 for findings with errors, and 2 for usage or input errors.

## What it checks

The validator checks the ERC-4361 ABNF, strict EIP-55 address checksums using original Keccak-256, temporal windows and optional `--at` session validity. It warns about SIWE prompt lookalikes when the grammar fails. With `--origin` it runs the nine-step wallet request origin verification; `--allowed-schemes`, `--default-scheme`, and `--dev-mode` configure that check. It also reports the ERC-191 signing preimage length and digest for the exact input bytes.

## Scope and non-goals

This is an offline message validator. It does not perform secp256k1 `ecrecover`, ERC-1271 RPC calls, ENS lookups, or session cookie management. A passing message alone does not verify a signature. Beyond raw grammar syntax, it intentionally bounds `Chain ID` to positive 64-bit integers (`1..2^64-1`, no leading zeros) and restricts SIWE domain and `--origin` ports to socket ports `0..65535` (while RFC 3986 `URI` and `Resources` fields allow arbitrary decimal ports).

## Contributing

Issues, synthetic fixtures, and pull requests are welcome. Run `bash check` from the project root before submitting changes.

Report bugs or request checks at https://github.com/bde-labs/siwe-message-check/issues. Ask questions and share fixtures at https://github.com/bde-labs/siwe-message-check/discussions.
