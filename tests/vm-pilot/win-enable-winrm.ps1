# What a customer administrator runs once, in an elevated PowerShell on the
# Windows machine, before using adctl's WinRM remote mode (help page "Windows").
# The pilot runs it through the qemu guest agent (tests/vm-pilot/winexec.py).
$ErrorActionPreference = 'Stop'
Enable-PSRemoting -Force -SkipNetworkProfileCheck | Out-Null
# Local administrators other than the built-in Administrator get a filtered
# (non-admin) token over the network unless this is set.
New-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' `
  -Name LocalAccountTokenFilterPolicy -Value 1 -PropertyType DWord -Force | Out-Null
# HTTPS listener with a self-signed certificate; adctl pins its fingerprint.
Get-ChildItem WSMan:\localhost\Listener | Where-Object Keys -contains 'Transport=HTTPS' | Remove-Item -Recurse -Force
$cert = New-SelfSignedCertificate -DnsName $env:COMPUTERNAME -CertStoreLocation Cert:\LocalMachine\My -NotAfter (Get-Date).AddYears(2)
New-Item -Path WSMan:\localhost\Listener -Transport HTTPS -Address * -CertificateThumbPrint $cert.Thumbprint -Force | Out-Null
if (-not (Get-NetFirewallRule -DisplayName 'WinRM HTTPS (adctl)' -ErrorAction SilentlyContinue)) {
  New-NetFirewallRule -DisplayName 'WinRM HTTPS (adctl)' -Direction Inbound -Protocol TCP -LocalPort 5986 -Action Allow -Profile Any | Out-Null
}
# The fingerprint to compare with the one adctl shows (SHA-256 of the certificate).
$sha = (Get-FileHash -Algorithm SHA256 -InputStream ([IO.MemoryStream]::new($cert.RawData))).Hash
"WinRM HTTPS listener ready on port 5986; certificate SHA-256: $sha"
