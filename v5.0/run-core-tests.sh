#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
bc="$(realpath "${1:?Provide Bouncy Castle 1.80 jar}")"
tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT
p=src/main/kotlin/com/hiensoft/vaultivon
kotlinc "$p"/{VaultCrypto,VaultData,DualBackup,RestoreChecks,OtpUri,RecoveryPhraseV5}.kt tests/CoreSelfTest.kt -cp "$bc" -include-runtime -d "$tmp/core-tests.jar"
java -Xmx1g -cp "$tmp/core-tests.jar:$bc" com.hiensoft.vaultivon.CoreSelfTestKt
