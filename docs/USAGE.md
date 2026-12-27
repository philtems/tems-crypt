# Usage — TeMS Crypt

## Two Modes

```bash
tems-crypt                      # graphical interface (default mode)
tems-crypt --console <command>  # pure console mode
```

Help documentation:

```bash
tems-crypt --version
tems-crypt --console --help
tems-crypt --console <command> --help
```

## Current Formats

- Encrypted files: `.tcrypt` v2 (`TCRYPT02`). v1 files are rejected.
- Keys: `TKEY0001` container encodable as `raw`, `hex`, `base64` or `pem`.
- Signatures: detached `.sig` file using `TSIG0001`.

## Encryption

```bash
# Password + compression
tems-crypt --console encrypt -i secret.txt -o secret.tcrypt \
  --password secret --compression zstd --compress-level 3

# Custom KDF
tems-crypt --console encrypt -i data.bin -o data.tcrypt \
  --password secret --kdf argon2 --kdf-params "m=19456,t=2,p=1"

# Symmetric key (32 bytes, AES-256/ChaCha20)
tems-crypt --console encrypt -i data.bin -o data.tcrypt \
  --key-file aes256.key --key-password keypass

# X25519 / RSA / Kyber recipient (repeatable)
tems-crypt --console encrypt -i doc.pdf -o doc.tcrypt \
  --recipient alice.pub --recipient bob.pub \
  --symmetric aes-256-gcm --compression zstd --preserve-mode --preserve-timestamps
```

Useful options: `--integrity blake3|sha256|sha3-256|sha3-512|xxh3|none`,
`--recursive`, `--include-hidden`, `--remove-original`, `--preserve-mode`,
`--preserve-timestamps`, `--progress` (console), `--key-password*`.

## Decryption

```bash
# Password
tems-crypt --console decrypt -i secret.tcrypt -o secret.txt --password secret --verify-integrity

# Protected key file
tems-crypt --console decrypt -i data.tcrypt -o data.bin \
  --key-file aes256.key --key-password keypass

# Asymmetric private key (X25519/RSA/Kyber)
tems-crypt --console decrypt -i doc.tcrypt -o doc.pdf --private-key alice.priv
```

Options: `--no-decompress`, `--verify-integrity`, `--restore-mode`,
`--restore-timestamps`, `--remove-encrypted`, `--no-clobber`, `--progress`.

## Hashing

```bash
tems-crypt --console hash -i file.bin -a sha256
tems-crypt --console hash -i file.bin --algorithms blake3,sha256 --format json
tems-crypt --console hash -i file.bin -a sha256 --check <hash_hex>
tems-crypt --console hash -i file.bin -a sha256 --format raw --output digest.bin
tems-crypt --console hash --stdin -a sha256
```

Algorithms: `blake3`, `sha256`, `sha3-256`, `sha3-512`, `xxh3`,
`pbkdf2-sha256`. Formats: `hex`, `base64`, `raw`, `json`.
`--check` requires a single algorithm and a `hex` or `base64` format.

## Keys

```bash
# Generation
tems-crypt --console key generate --type aes-256 --output aes.key --format hex --no-encrypt
tems-crypt --console key generate --type rsa-2048 --output rsa.priv --public rsa.pub --format pem
tems-crypt --console key generate --type ecdsa-p256 --output ec.priv --public ec.pub --format pem
tems-crypt --console key generate --type ed25519 --output sign.priv --public sign.pub --format pem --encrypt --key-password pass
tems-crypt --console key generate --type kyber-768 --output kyber.priv --public kyber.pub --format raw

# Inspection / fingerprint / conversion
tems-crypt --console key info --key-file aes.key --verbose
tems-crypt --console key fingerprint --key-file sign.priv --algorithm blake3
tems-crypt --console key convert --input aes.key --output aes.pem --from hex --to pem
```

Types: `aes-128`, `aes-256`, `chacha20`, `x25519`, `ed25519`, `rsa-2048`,
`rsa-3072`, `rsa-4096`, `ecdsa-p256`, `ecdsa-p384`, `kyber-768`.

## Information and Integrity Verification

```bash
tems-crypt --console info -i secret.tcrypt --verbose

# Symmetric verification
tems-crypt --console verify -i secret.tcrypt --password secret
tems-crypt --console verify -i data.tcrypt --key-file aes.key --key-password keypass

# Asymmetric verification
tems-crypt --console verify -i doc.tcrypt --private-key alice.priv
```

A file without a stored hash is explicitly rejected.

## Ed25519 Signatures

```bash
tems-crypt --console sign -i doc.txt --private-key sign.priv -o doc.txt.sig
tems-crypt --console verify-signature -i doc.txt --signature doc.txt.sig --public-key sign.pub
```

## SSL/TLS Certificates and CSRs

```bash
# CSR
tems-crypt --console cert csr generate --private-key leaf.priv -o web.csr \
  --common-name www.example.test --san-dns www.example.test --san-dns example.test \
  --key-usage digital-signature,key-encipherment --extended-key-usage server-auth

tems-crypt --console cert csr inspect -i web.csr
tems-crypt --console cert csr verify -i web.csr

# Root CA
tems-crypt --console cert ca create --private-key ca.priv -o ca.crt \
  --common-name "My Root CA" --organization "Example" --country BE \
  --ca --path-len 1 --days 3650

# Self-signed
tems-crypt --console cert self-signed --private-key leaf.priv -o leaf.crt \
  --common-name leaf.example.test --san-dns leaf.example.test --days 365

# Issuance from CSR
tems-crypt --console cert issue --csr web.csr --ca-cert ca.crt --ca-key ca.priv \
  -o www.crt --days 365 \
  --crl-url http://crl.example.test/root.crl \
  --ocsp-url http://ocsp.example.test/ --policy-oid 1.2.3.4.5

# Inspection / chain / bundle / conversion
tems-crypt --console cert inspect -i www.crt
tems-crypt --console cert verify-chain --cert www.crt --ca ca.crt
tems-crypt --console cert bundle --cert www.crt --ca ca.crt -o fullchain.pem
tems-crypt --console cert convert -i www.crt -o www.der --format der
```

Extended options: validity (`--days`, `--not-before`, `--not-after`), serial
(`--serial`), hash (`--signature-hash sha256|sha384|sha512`), CRL/AIA/policies,
custom extensions `OID:critical|noncritical:HEX_DER`.

## Benchmark

```bash
tems-crypt --console benchmark --algorithms blake3,sha256,sha3-256,xxh3,kyber-768 --data-size 104857600
```

Accepted algorithms: `aes-256-gcm`, `chacha20`, `blake3`, `sha256`,
`sha3-256`, `sha3-512`, `xxh3`, `kyber-768`.

## Graphical Interface

Simply run `tems-crypt`. The screens provide the features above: Encrypt,
Decrypt, Hash, Keys, Inspect, Verify, Sign / verify, Certificates, Benchmark
and About. The bottom log displays results and errors; operations run in the
background.
