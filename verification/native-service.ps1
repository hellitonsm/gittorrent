param(
    [Parameter(Mandatory = $true)][string] $Binary,
    [switch] $Elevate
)

$ErrorActionPreference = 'Stop'
$principal = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    if ($Elevate) {
        $callback = $PSCommandPath.Replace("'", "''")
        $target = (Resolve-Path -LiteralPath $Binary).Path.Replace("'", "''")
        $log = [System.IO.Path]::GetTempFileName()
        $quotedLog = $log.Replace("'", "''")
        $command = @"
try {
    `$global:LASTEXITCODE = 0
    & '$callback' -Binary '$target' *>&1 | Out-File -LiteralPath '$quotedLog' -Encoding utf8
    exit `$LASTEXITCODE
} catch {
    `$_ | Out-File -LiteralPath '$quotedLog' -Append -Encoding utf8
    exit 1
}
"@
        $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($command))
        try {
            $shell = (Get-Process -Id $PID).Path
            try {
                $child = Start-Process -FilePath $shell -Verb RunAs -WindowStyle Hidden -Wait -PassThru `
                    -ArgumentList @('-NoProfile', '-NonInteractive', '-EncodedCommand', $encoded)
            } catch {
                Write-Output "O Windows não concedeu a elevação para o ensaio: $_"
                exit 77
            }
            Get-Content -LiteralPath $log
            exit $child.ExitCode
        } finally {
            Remove-Item -LiteralPath $log -Force
        }
    }
    Write-Output 'O Service Control Manager exige um processo elevado para instalar o serviço de teste.'
    exit 77
}

$kinds = @('registry', 'daemon')
foreach ($kind in $kinds) {
    if (Get-Service -Name "p2pgit-$kind" -ErrorAction SilentlyContinue) {
        Write-Output "O serviço p2pgit-$kind já existe. Use um host de teste livre desse serviço."
        exit 77
    }
}

function Wait-ServiceTcp {
    param([string] $Name, [int] $Port)
    $until = [DateTime]::UtcNow.AddSeconds(25)
    do {
        $service = Get-CimInstance -ClassName Win32_Service -Filter "Name = '$Name'"
        if ($service.State -eq 'Stopped' -and $service.ExitCode -ne 0) {
            throw "$Name parou com código $($service.ExitCode) antes de abrir a escuta."
        }
        if ($service.State -eq 'Running' -and $service.ProcessId -gt 0) {
            $listeners = Get-NetTCPConnection -OwningProcess $service.ProcessId -State Listen -ErrorAction SilentlyContinue
            if ($Port -gt 0) {
                $listeners = $listeners | Where-Object { $_.LocalPort -eq $Port -and $_.LocalAddress -eq '127.0.0.1' }
            }
            if ($listeners) {
                return
            }
        }
        Start-Sleep -Milliseconds 250
    } while ([DateTime]::UtcNow -lt $until)
    throw "$Name não abriu a escuta TCP. Estado=$($service.State), PID=$($service.ProcessId), código=$($service.ExitCode)."
}

$temp = (Resolve-Path -LiteralPath ([System.IO.Path]::GetTempPath())).Path.TrimEnd('\')

function Remove-TestFixture {
    param([string] $Path)
    $directory = Get-Item -LiteralPath $Path -Force
    if (-not $directory.PSIsContainer -or $directory.Attributes.HasFlag([IO.FileAttributes]::ReparsePoint) -or
        $directory.FullName -ne $Path -or $directory.Parent.FullName -ne $temp -or
        $directory.Name -notmatch '^p2pgit-scm-[0-9a-f]{32}$') {
        throw "Diretório temporário inesperado: $Path"
    }
    Remove-Item -LiteralPath $directory.FullName -Force -Recurse
}

$installer = Join-Path $PSScriptRoot '../scripts/p2pgit-service.ps1'
$root = [System.IO.Directory]::CreateDirectory(
    (Join-Path $temp ('p2pgit-scm-' + [guid]::NewGuid().ToString('N')))
).FullName
$testExe = Join-Path $root 'git_torrent.exe'
$created = [System.Collections.Generic.List[string]]::new()
$failure = $null

try {
    Copy-Item -LiteralPath (Resolve-Path -LiteralPath $Binary).Path -Destination $testExe
    $reservation = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, 0)
    $reservation.Start()
    $registryPort = $reservation.LocalEndpoint.Port
    $reservation.Stop()

    foreach ($kind in $kinds) {
        $config = Join-Path $root "p2pgit/services/$kind/config.json"
        $worker = Join-Path $root "$kind-work"
        $data = Join-Path $root "data/p2pgit/$kind"
        $arguments = @('service', 'configure', $kind, '--config', $config,
            '--working-dir', $worker, '--data-dir', $data)
        if ($kind -eq 'registry') {
            $arguments += @('--listen', "127.0.0.1:$registryPort")
        }
        & $testExe @arguments
        if ($LASTEXITCODE -ne 0) { throw "service configure $kind falhou com código $LASTEXITCODE." }
        $created.Add($kind)
        & $installer -Action install -Kind $kind -Config $config -Binary $testExe
        $port = if ($kind -eq 'registry') { $registryPort } else { 0 }
        Wait-ServiceTcp "p2pgit-$kind" $port
        if ($kind -eq 'registry') {
            $registryIdentity = Join-Path $data 'registry-identity.json'
            $identityBefore = (Get-FileHash -LiteralPath $registryIdentity).Hash
        }
        & $installer -Action stop -Kind $kind
        (Get-Service -Name "p2pgit-$kind").WaitForStatus('Stopped', [TimeSpan]::FromSeconds(25))
        $stopped = Get-CimInstance -ClassName Win32_Service -Filter "Name = 'p2pgit-$kind'"
        if ($stopped.ExitCode -ne 0) { throw "O serviço $kind terminou com código $($stopped.ExitCode)." }
        & $installer -Action start -Kind $kind
        Wait-ServiceTcp "p2pgit-$kind" $port
        if ($kind -eq 'registry' -and (Get-FileHash -LiteralPath $registryIdentity).Hash -ne $identityBefore) {
            throw 'O registry mudou de identidade após reiniciar.'
        }
        Write-Output "SCM: instalação, escuta, parada limpa e reinício verificados para $kind."
    }
} catch {
    $failure = $_
} finally {
    $cleanupFailed = $false
    foreach ($kind in $created) {
        $entry = Get-ItemProperty -LiteralPath "HKLM:/SYSTEM/CurrentControlSet/Services/p2pgit-$kind" -ErrorAction SilentlyContinue
        if ($entry -and $entry.ImagePath.IndexOf($testExe, [StringComparison]::OrdinalIgnoreCase) -ge 0) {
            try { & $installer -Action remove -Kind $kind }
            catch { Write-Error $_ -ErrorAction Continue; $cleanupFailed = $true }
        }
    }
    if ($cleanupFailed) {
        Write-Error "O serviço de teste precisa ser removido antes de excluir $root." -ErrorAction Continue
    } else {
        try { Remove-TestFixture $root }
        catch { Write-Error $_ -ErrorAction Continue; $cleanupFailed = $true }
    }
}
if ($failure) { throw $failure }
if ($cleanupFailed) { exit 1 }
