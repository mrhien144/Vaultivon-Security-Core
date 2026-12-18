param([Parameter(Mandatory=$true)][string]$BcJar)
$ErrorActionPreference='Stop'
$BcJar=(Resolve-Path -LiteralPath $BcJar).Path
$p=Join-Path $PSScriptRoot 'src/main/kotlin/com/hiensoft/vaultivon'
$files=@('VaultCrypto','VaultData','DualBackup','RestoreChecks','OtpUri','RecoveryPhraseV5') | ForEach-Object { Join-Path $p "$_.kt" }
$files+=Join-Path $PSScriptRoot 'tests/CoreSelfTest.kt'
$tmp=Join-Path ([IO.Path]::GetTempPath()) ([guid]::NewGuid().ToString())
New-Item -ItemType Directory -Path $tmp | Out-Null
try {
  $jar=Join-Path $tmp 'core-tests.jar'
  & kotlinc @files -cp $BcJar -include-runtime -d $jar
  if($LASTEXITCODE -ne 0){throw 'Core test compilation failed.'}
  & java -Xmx1g -cp "$jar;$BcJar" com.hiensoft.vaultivon.CoreSelfTestKt
  if($LASTEXITCODE -ne 0){throw 'Core tests failed.'}
} finally { Remove-Item -LiteralPath $tmp -Recurse -Force }
