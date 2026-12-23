# macOS Endpoint Security client

`rabbitdlp_es_client.c` is the live AUTH subscriber for USB and egress folders.
It needs:

- macOS
- root
- the restricted entitlement `com.apple.developer.endpoint-security.client`
- Full Disk Access (TCC)
- a Developer ID signature and, for a system extension, notarization

Without that entitlement `es_new_client` returns `ES_NEW_CLIENT_RESULT_ERR_NOT_ENTITLED`.
The Python control in `../macos_prewrite.py` then cannot deny. It stays in audit or
falls back to encrypt-on-egress.

Build on a Mac:

```sh
clang -fblocks -O2 -framework EndpointSecurity \
  -o rabbitdlp-es-client rabbitdlp_es_client.c
codesign --entitlements rabbitdlp-es.entitlements -s "Developer ID Application: …" rabbitdlp-es-client
./rabbitdlp-es-client probe
```

This tree does not ship a signed system extension. CI on Linux does not compile
this client. A deny on a real Mac with the entitlement is still a field test.
