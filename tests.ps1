#requires -Version 7.2
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'CmsTools.psm1') -Force
function Assert-Rejection([scriptblock]$Run, [string]$Name) {
    try { $null = & $Run }
    catch {
        if ($_.Exception -is [System.Management.Automation.CommandNotFoundException]) { throw }
        Write-Output "ok - rejected $Name"
        return
    }
    throw "Accepted $Name"
}

$root = Join-Path $PSScriptRoot ('out/' + [guid]::NewGuid().ToString('N'))
$doc = Join-Path $PSScriptRoot 'example.txt'
$signature = New-DemoSignature $doc $root
$pin = $signature.SignerSHA256
$path = $signature.Signature
$check = Test-DetachedSignature $doc $path $pin
if (-not $check.SignatureValid -or $check.ChainChecked) { throw 'Invalid result' }
Write-Output 'ok - detached signature'
$other = Join-Path $root 'other.txt'
[System.IO.File]::WriteAllText($other, 'Other content')
Assert-Rejection { Test-DetachedSignature $other $path $pin } 'different document'
Assert-Rejection { Test-DetachedSignature $doc $path ('0' * 64) } 'unexpected signer'
Assert-Rejection { Test-DetachedSignature $doc $other $pin } 'malformed CMS'
Assert-Rejection { New-DemoSignature $doc $root } 'overwrite'
