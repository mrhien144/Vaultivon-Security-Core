# Vaultivon v5.0 — security review candidate

Selected security source, not the complete Android app or independent certification. The app source and this snapshot must match before a signed release. Read ARCHITECTURE.md. Use synthetic data.

Run `bash run-core-tests.sh /path/to/bcprov-jdk18on-1.80.jar` or `powershell -NoProfile -ExecutionPolicy Bypass -File .\run-core-tests.ps1 -BcJar C:\path\bcprov-jdk18on-1.80.jar` using JDK 17+ and Kotlin. Android device integration must be tested separately.
