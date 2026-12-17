# Reconstructed benign lab test and payload inspection.
$command = 'Write-Output "SOC-LAB-TEST-001"'
$encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($command))
# Execute only the known benign test command generated above.
powershell.exe -NoProfile -EncodedCommand $encoded
# Decode as text without executing the decoded content.
[Text.Encoding]::Unicode.GetString([Convert]::FromBase64String($encoded))
