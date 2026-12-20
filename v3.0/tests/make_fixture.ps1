$ErrorActionPreference = 'Stop'
$rsa = [System.Security.Cryptography.RSACng]::new(2048)
$request = [System.Security.Cryptography.X509Certificates.CertificateRequest]::new('CN=example.test', $rsa, [System.Security.Cryptography.HashAlgorithmName]::SHA256, [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
$names = [System.Security.Cryptography.X509Certificates.SubjectAlternativeNameBuilder]::new()
foreach ($dnsName in @('example.test','ag.example.test','google.example.test','trace.example.test','speed.example.test')) { $names.AddDnsName($dnsName) }
$request.CertificateExtensions.Add($names.Build())
$certificate = $request.CreateSelfSigned([DateTimeOffset]::UtcNow.AddMinutes(-10), [DateTimeOffset]::UtcNow.AddDays(2))
$parts = $rsa.ExportParameters($true)
$fixture = @{ cert = [Convert]::ToBase64String($certificate.RawData) }
foreach ($part in @('Modulus','Exponent','D','P','Q','DP','DQ','InverseQ')) { $fixture[$part] = [Convert]::ToBase64String($parts.$part) }
$fixture | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $PSScriptRoot 'tls-fixture.json') -Encoding UTF8
$certificate.Dispose()
$rsa.Dispose()
