# Vaultivon v5.1 — security review candidate

Selected security source, not the complete Android app or independent certification. The app source and this snapshot must match before a signed release. Read ARCHITECTURE.md. Use synthetic data.

Run `bash run-core-tests.sh /path/to/bcprov-jdk18on-1.80.jar` or `powershell -NoProfile -ExecutionPolicy Bypass -File .\run-core-tests.ps1 -BcJar C:\path\bcprov-jdk18on-1.80.jar` using JDK 17+ and Kotlin. Android device integration must be tested separately.

5.1 retains the v5.0 portable and local vault cryptographic core byte-for-byte. The biometric wrapper detects missing keys explicitly. Foreground biometric prompt orchestration and OAuth error messages changed in the private MainActivity, which is outside the review snapshot. No device test or independent security audit is claimed.
