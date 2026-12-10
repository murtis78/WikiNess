[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
$PSNativeCommandUseErrorActionPreference = $false
& wikiness @args
exit $LASTEXITCODE
