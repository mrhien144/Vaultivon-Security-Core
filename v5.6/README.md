# Vaultivon v5.6 — selected security review source

This snapshot preserves the v5.1 cryptographic core and Android protection components. The 2FA QR scanner now runs in the existing secured Activity, requests camera permission when explicitly opened, tracks lifecycle, validates TOTP QR payloads locally and returns a parsed draft only. MainActivity changes require the user to explicitly initiate biometric unlock, preserve the background lock, and add Back navigation plus Google Play update availability checks. The complete commercial UI is not included.

See ARCHITECTURE.md. Run the supplied core tests with JDK 17+, Kotlin and Bouncy Castle 1.80. Android integration, device and independent security review are separate requirements; this snapshot is not an audit or certification.
