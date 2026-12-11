param(
    [Parameter(Mandatory = $true, Position = 0)]
    [ValidateSet("install", "remove", "start", "stop", "status")]
    [string] $Action,
    [Parameter(Mandatory = $true, Position = 1)]
    [ValidateSet("registry", "daemon")]
    [string] $Kind,
    [Parameter(Position = 2)]
    [string] $Config,
    [Parameter(Position = 3)]
    [string] $Binary
)

$ErrorActionPreference = "Stop"
$serviceName = "p2pgit-$Kind"
$serviceAccount = "NT SERVICE\$serviceName"

function Invoke-Icacls {
    param(
        [Parameter(Mandatory = $true)][string] $Path,
        [Parameter(Mandatory = $true)][string] $Rights,
        [switch] $Recursive
    )

    $arguments = @($Path, "/grant", "${serviceAccount}:$Rights")
    if ($Recursive) { $arguments += "/T" }
    $arguments += @("/C", "/Q")
    & icacls.exe @arguments
    if ($LASTEXITCODE -ne 0) {
        throw "icacls failed for '$Path' with exit code $LASTEXITCODE"
    }
}

function Grant-ServicePaths {
    param(
        [Parameter(Mandatory = $true)][string] $ConfigPath,
        [Parameter(Mandatory = $true)][string] $BinaryPath
    )

    $settings = Get-Content -LiteralPath $ConfigPath -Raw | ConvertFrom-Json
    if ($settings.kind -ne $Kind) { throw "Config kind does not match '$Kind'" }
    foreach ($path in @($settings.working_dir, $settings.data_dir)) {
        if (-not [System.IO.Path]::IsPathFullyQualified($path) -or
            -not (Test-Path -LiteralPath $path -PathType Container)) {
            throw "Service directory must exist and be absolute: $path"
        }
    }
    $configDirectory = Split-Path -Parent $ConfigPath
    $dataDirectory = [System.IO.Path]::GetFullPath($settings.data_dir)
    $directoryRights = if ((Split-Path -Leaf $configDirectory) -eq "services") {
        "(RX)"
    } else {
        "(RX,WDAC)"
    }
    Invoke-Icacls $configDirectory $directoryRights
    Invoke-Icacls $ConfigPath "(R,WDAC)"
    Invoke-Icacls $dataDirectory "(OI)(CI)F" -Recursive

    $binaryDirectory = Split-Path -Parent $BinaryPath
    Invoke-Icacls $binaryDirectory "(RX)"
    Invoke-Icacls $BinaryPath "(RX)"

    if ($Kind -eq "registry") {
        Invoke-Icacls $settings.working_dir "(RX)"
        # Opening the existing registry identity uses a directory handle to its state folder's parent.
        Invoke-Icacls (Split-Path -Parent $dataDirectory) "(RX)"
        if ($settings.tls_key) {
            if (-not (Test-Path -LiteralPath $settings.tls_key -PathType Leaf)) {
                throw "TLS key does not exist: $($settings.tls_key)"
            }
            Invoke-Icacls $settings.tls_key "(R,WDAC)"
        }
        if ($settings.tls_cert) {
            if (-not (Test-Path -LiteralPath $settings.tls_cert -PathType Leaf)) {
                throw "TLS certificate does not exist: $($settings.tls_cert)"
            }
            Invoke-Icacls $settings.tls_cert "(R)"
        }
    } else {
        Invoke-Icacls $settings.working_dir "(OI)(CI)(RX)" -Recursive
        $repositoryMetadata = Join-Path $settings.working_dir ".p2pgit"
        if (Test-Path -LiteralPath $repositoryMetadata -PathType Container) {
            Invoke-Icacls $repositoryMetadata "(RX,WD,DC)"
            $identityPath = Join-Path $repositoryMetadata "identity.json"
            if (Test-Path -LiteralPath $identityPath -PathType Leaf) {
                Invoke-Icacls $identityPath "(R,WDAC)"
            }
            foreach ($stateFile in @("inbox-prs.json", "seq")) {
                $statePath = Join-Path $repositoryMetadata $stateFile
                if (Test-Path -LiteralPath $statePath -PathType Leaf) {
                    Invoke-Icacls $statePath "(M)"
                }
            }
        }
    }
}

switch ($Action) {
    "install" {
        if (-not $Config -or -not $Binary) {
            throw "install requires CONFIG and BINARY paths"
        }
        $exePath = (Resolve-Path $Binary).Path
        $configPath = (Resolve-Path $Config).Path
        $binPath = "`"$exePath`" service host --config `"$configPath`""
        & sc.exe create $serviceName 'binPath=' $binPath 'start=' 'auto' 'DisplayName=' "p2pgit $Kind" 'obj=' $serviceAccount
        if ($LASTEXITCODE -ne 0) { throw "sc.exe create failed with exit code $LASTEXITCODE" }
        & sc.exe failure $serviceName 'reset=' '60' 'actions=' 'restart/5000/restart/5000/restart/5000'
        if ($LASTEXITCODE -ne 0) { throw "sc.exe failure configuration failed with exit code $LASTEXITCODE" }
        Grant-ServicePaths $configPath $exePath
        & sc.exe start $serviceName
        if ($LASTEXITCODE -ne 0) { throw "sc.exe start failed with exit code $LASTEXITCODE" }
    }
    "remove" {
        $service = Get-Service -Name $serviceName -ErrorAction SilentlyContinue
        if ($service -and $service.Status -ne "Stopped") {
            & sc.exe stop $serviceName | Out-Null
            $service.WaitForStatus("Stopped", [TimeSpan]::FromSeconds(30))
        }
        & sc.exe delete $serviceName
        if ($LASTEXITCODE -ne 0) { throw "sc.exe delete failed with exit code $LASTEXITCODE" }
    }
    "start" {
        & sc.exe start $serviceName
        if ($LASTEXITCODE -ne 0) { throw "sc.exe start failed with exit code $LASTEXITCODE" }
    }
    "stop" {
        & sc.exe stop $serviceName
        if ($LASTEXITCODE -ne 0) { throw "sc.exe stop failed with exit code $LASTEXITCODE" }
    }
    "status" {
        & sc.exe query $serviceName
        if ($LASTEXITCODE -ne 0) { throw "sc.exe query failed with exit code $LASTEXITCODE" }
    }
}
