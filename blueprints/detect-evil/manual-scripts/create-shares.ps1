# Run on domain controller
$lowpriv = "OlaBruker"
$highpriv = "OlaAdmin"
## Create a new AD users $lowpriv and $highpriv
foreach ($user in $lowpriv, $highpriv) {
    if (-not (Get-ADUser -Filter "SamAccountName -eq '$user'")) {
        New-ADUser -Name $user -SamAccountName $user -AccountPassword (Read-Host -AsSecureString "AccountPassword") -Enabled $true
    }
}

# Creates 15 folders in C:\Shares, named Share[1-15] and creates an SMB share from each folder called Logs[1-15]
# Denies user $lowpriv access to the shares

foreach ($number in 1..15) {
    $path = "C:\Shares\Share$number"
    if (-not (Test-Path -LiteralPath $path)) {
        New-Item -Path $path -ItemType Directory
    }

    if (-not (Get-SmbShare -Name "Logs$number" -ErrorAction SilentlyContinue)) {
        New-SmbShare -Name "Logs$number" -Description "Test Share $number" -Path $path -NoAccess $lowpriv -FullAccess 'Everyone'
    }
}

# Create a single share only accessible by $highpriv
$path = "C:\Shares\Share16"
if (-not (Test-Path -LiteralPath $path)) {
    New-Item -Path $path -ItemType Directory
}

if (-not (Get-SmbShare -Name "Logs16" -ErrorAction SilentlyContinue)) {
    New-SmbShare -Name "Logs16" -Description "Only $highpriv HasAccess" -Path $path -FullAccess $highpriv
}
