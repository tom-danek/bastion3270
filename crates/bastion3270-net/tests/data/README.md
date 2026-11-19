# Test data of `bastion3270-net`

## `wycheproof/`

ECDSA verification vectors of Project Wycheproof, copied unchanged from
<https://github.com/C2SP/wycheproof> (`testvectors_v1/`, commit
`65ca494727a52944c204441c860b039e6786b99b`), licensed under the Apache License, Version 2.0:

* `ecdsa_secp256r1_sha512_test.json`
* `ecdsa_secp384r1_sha512_test.json`
* `ecdsa_secp521r1_sha512_test.json`

To update them, download the same files from a newer commit and change the commit above.

## `openssl/`

ECDSA signatures on P-521 with SHA-256 and SHA-384, for which Wycheproof has no vectors. They
were made with OpenSSL (`openssl dgst -sha256 -sign`) by a key generated for these tests and
are written in Wycheproof's `ecdsa_verify_schema_v1.json` format. The invalid cases are the
valid signatures with a changed message, a changed last byte of the signature, or a signature
made with another hash.
