#requires -Version 7.2
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'CmsTools.psm1') -Force
$document = Join-Path $PSScriptRoot 'example.txt'
$dest = Join-Path $PSScriptRoot ('out/' + [guid]::NewGuid().ToString('N'))
$demo = New-DemoSignature -Document $document -Directory $dest
$demo | Format-List
Test-DetachedSignature -Document $document -Signature $demo.Signature -ExpectedSignerSHA256 $demo.SignerSHA256 | Format-List
