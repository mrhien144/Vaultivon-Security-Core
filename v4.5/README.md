# Vaultivon 4.5 — Security source review

This snapshot includes the five platform-independent core files and ten Android security-related integration files, plus relevant Android manifest and backup policy XML. The Kotlin files are exact copies from the app source; SHA256SUMS records their bytes. The review tests are derived from the app's JVM tests, excluding commercial purchase verification. The complete app UI, payment/entitlement implementation, signing material and actual user data are not included. See [architecture and limits](ARCHITECTURE.md). This is source-available under the repository license, not an OSI open-source license or a certificate of security.

## Run the standalone core tests
Use JDK 17+, Kotlin compiler 2.1.x, and Bouncy Castle `org.bouncycastle:bcprov-jdk18on:1.80` obtained from Maven Central. From this directory on Linux/macOS:

```sh
bash run-core-tests.sh /path/to/bcprov-jdk18on-1.80.jar
```

On Windows PowerShell:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\run-core-tests.ps1 -BcJar C:\path\bcprov-jdk18on-1.80.jar
```

Use synthetic data only. The tests exercise encryption, wrong passwords, tampering, VLT4 backup/recovery, legacy local migration, generator, OTP and parsing. They do not verify Android integration or real Google purchases. Android-specific files are available for inspection and require the private app's integration to build.

Report security concerns privately as described in [SECURITY.md](../SECURITY.md). Never send actual secrets or vault data.
