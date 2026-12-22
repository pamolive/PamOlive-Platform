# Kerberos 1.22.5 native candidate — ABI refusal

This is a DATA review of [GitHub Actions run 50992831768, attempt 1](https://github.com/pamolive/PamOlive-Platform/actions/runs/50992831768/attempts/1), artifact `krb5-1225-native-DATA-50992831768-1` (ID `17519434036`). The build is isolated, offline after material acquisition, and does not change the PamOlive product image.

The MIT source signature was verified before the build. All 11 regenerated quilt patches returned zero with no fuzz or offset, and the patched file hashes matched the in-memory expected tree. `dpkg-buildpackage` returned zero after its native tests and produced the ten required runtime/SDK packages for `1.22.5-0+pamolive1`.

The subsequent export-by-export ABI comparison **refused** the candidate with `ABI_old_export_changed`. The build container's installed Debian baseline exports 171 symbols from `libgssapi-krb5-2`; the candidate exports 170. The missing default-visible function is `gss_krb5int_unseal_token_v3@gssapi_krb5_2_MIT`. No other old export was removed or altered in the four measured libraries. The candidate adds one `libk5crypto3` and six `libkrb5-3` exports; these additions also need review. The compared baseline is the disposable builder, not the exact PamOlive product image, so this is not final product ABI evidence.

MIT's [GSS message-token refactor](https://github.com/krb5/krb5/commit/7ae0adcdf16687810f747e284c9fb571a561c5bd) removed that export while replacing the older token parser. The signed 1.22.5 source contains no definition of the removed function. Restoring the old implementation would risk reintroducing the parser it replaced. A compatible adapter would need a separate design, tests for the old calling convention and malformed tokens, and independent AppSec review. An intentional ABI transition instead requires a complete consumer inventory and a new product compatibility decision. Neither is approved by this build.

The semantic review of the three omitted Debian patches (OpenSSL compatibility, KKDCP hostname verification, LDAP bounds) remains open. The product image still uses Debian `1.21.3-5+deb13u2`, its scan findings remain open, and no scanner exception has been added.

## Isolated GSS consumer diagnostic

[Run 51012065055, attempt 1](https://github.com/pamolive/PamOlive-Platform/actions/runs/51012065055/attempts/1), artifact `krb5-1225-native-DATA-51012065055-1` (ID `17527207388`), repeated the native build: `dpkg-buildpackage` returned zero and the strict ABI comparison refused the same missing export. The workflow is red for that admission refusal. Its separate diagnostic step succeeded and produced `candidate-consumer-DATA.json`.

The diagnostic extracted the matching runtime and SDK packages in the disposable builder, compiled the pinned existing GSS consumer, and bound its loaded `libgssapi_krb5.so.2` and `libkrb5.so.3` paths to the candidate package bytes. Kerberos mechanism enumeration succeeded. A password acquisition attempted one connection only to a synthetic loopback KDC, received no credentials, and timed out in 2.016 seconds. The container had no external network. This demonstrates that **this consumer's basic path works** with the candidate; it does not prove that other consumers tolerate the removed export, that authentication with a real KDC works, or that the image is admissible.
