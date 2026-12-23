using namespace System.IO
using namespace System.Security.Cryptography
using namespace System.Security.Cryptography.Pkcs
using namespace System.Security.Cryptography.X509Certificates

#requires -Version 7.2
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Security.Cryptography.Pkcs

function Read-SmallDocument {
    param([string]$Path)
    $item = Get-Item -LiteralPath $Path
    if ($item -isnot [FileInfo] -or $item.Length -lt 1 -or $item.Length -gt 16MB) {
        throw 'Expected a non-empty local file up to 16 MiB.'
    }
    return ,([File]::ReadAllBytes($item.FullName))
}

function Write-NewArtifact {
    param([string]$Path, [byte[]]$Bytes)
    $stream = [File]::Open($Path, [FileMode]::CreateNew, [FileAccess]::Write, [FileShare]::None)
    try { $stream.Write($Bytes, 0, $Bytes.Length) }
    finally { $stream.Dispose() }
}

function New-DemoSignature {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Document,
        [Parameter(Mandatory)][string]$Directory
    )
    $data = Read-SmallDocument $Document
    $folder = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Directory)
    $null = [Directory]::CreateDirectory($folder)
    $sigPath = [Path]::Combine($folder, 'document.p7s')
    $certPath = [Path]::Combine($folder, 'signer.cer')
    if ([File]::Exists($sigPath) -or [File]::Exists($certPath)) {
        throw 'Output exists. Choose a fresh directory.'
    }

    $key = [RSA]::Create(3072)
    try {
        $request = [CertificateRequest]::new(
            'CN=Local CMS Demonstration', $key, [HashAlgorithmName]::SHA256, [RSASignaturePadding]::Pkcs1
        )
        $usage = [X509KeyUsageExtension]::new([X509KeyUsageFlags]::DigitalSignature, $true)
        $request.CertificateExtensions.Add($usage)
        $now = [DateTimeOffset]::UtcNow
        $cert = $request.CreateSelfSigned($now.AddMinutes(-1), $now.AddDays(1))
        try {
            $cms = [SignedCms]::new([ContentInfo]::new($data), $true)
            $signer = [CmsSigner]::new($cert)
            $signer.DigestAlgorithm = [Oid]::new('2.16.840.1.101.3.4.2.1') # SHA-256
            $signer.IncludeOption = [X509IncludeOption]::EndCertOnly
            $cms.ComputeSignature($signer, $true)
            Write-NewArtifact $sigPath ($cms.Encode())
            Write-NewArtifact $certPath ($cert.RawData)
            [pscustomobject]@{
                Signature = $sigPath
                Certificate = $certPath
                SignerSHA256 = $cert.GetCertHashString([HashAlgorithmName]::SHA256)
            }
        } finally { $cert.Dispose() }
    } finally { $key.Dispose() }
}

function Test-DetachedSignature {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Document,
        [Parameter(Mandatory)][string]$Signature,
        [Parameter(Mandatory)][ValidatePattern('^[a-fA-F0-9]{64}$')][string]$ExpectedSignerSHA256
    )
    $data = Read-SmallDocument $Document
    $signatureBytes = Read-SmallDocument $Signature
    # Require detached content: never silently verify bytes embedded in a CMS file.
    $probe = [SignedCms]::new()
    $probe.Decode($signatureBytes)
    if ($probe.ContentInfo.Content.Length -ne 0) { throw 'Expected detached content.' }
    $cms = [SignedCms]::new([ContentInfo]::new($data), $true)
    $cms.Decode($signatureBytes)
    if ($cms.SignerInfos.Count -ne 1) { throw 'Expected one signer.' }
    $certificate = $cms.SignerInfos[0].Certificate
    if ($null -eq $certificate) { throw 'Signer certificate missing.' }
    $fingerprint = $certificate.GetCertHashString([HashAlgorithmName]::SHA256)
    if ($fingerprint -ne $ExpectedSignerSHA256) { throw 'Unexpected signer.' }
    # This demo pins the exact certificate, without asserting public PKI trust.
    $cms.CheckSignature($true)
    [pscustomobject]@{
        SignatureValid = $true
        SignerSHA256 = $fingerprint
        ChainChecked = $false
    }
}
Export-ModuleMember -Function New-DemoSignature, Test-DetachedSignature
