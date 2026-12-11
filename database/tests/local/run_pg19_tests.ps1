param(
    [string]$PgBin = "C:\Program Files\PostgreSQL\19\bin",
    [int]$Port = 55432
)

$ErrorActionPreference = "Stop"

$RepoRoot = Resolve-Path (Join-Path $PSScriptRoot "..\..\..")
$MigrationsDir = Join-Path $RepoRoot "database\migrations"
$ShimSql = Join-Path $PSScriptRoot "000_local_supabase_shim.sql"
$ValidationSql = Join-Path $RepoRoot "database\tests\validate_schema_and_rls.sql"

$DataDir = Join-Path $env:TEMP ("certishield_pg19_" + [guid]::NewGuid().ToString("N").Substring(0, 8))
$RunId = [guid]::NewGuid().ToString("N")
$LogFile = Join-Path $env:TEMP "certishield_pg19_$RunId.server.log"
$InitOut = Join-Path $env:TEMP "certishield_pg19_$RunId.init.out.log"
$InitErr = Join-Path $env:TEMP "certishield_pg19_$RunId.init.err.log"
$StartOut = Join-Path $env:TEMP "certishield_pg19_$RunId.start.out.log"
$StartErr = Join-Path $env:TEMP "certishield_pg19_$RunId.start.err.log"
$StopOut = Join-Path $env:TEMP "certishield_pg19_$RunId.stop.out.log"
$StopErr = Join-Path $env:TEMP "certishield_pg19_$RunId.stop.err.log"

$InitDb = Join-Path $PgBin "initdb.exe"
$PgCtl = Join-Path $PgBin "pg_ctl.exe"
$Psql = Join-Path $PgBin "psql.exe"

function Invoke-LocalProcess {
    param(
        [Parameter(Mandatory=$true)][string]$FilePath,
        [Parameter(Mandatory=$true)][string[]]$ArgumentList,
        [Parameter(Mandatory=$true)][int]$TimeoutSeconds,
        [Parameter(Mandatory=$true)][string]$StdOutPath,
        [Parameter(Mandatory=$true)][string]$StdErrPath
    )

    $quotedArgs = $ArgumentList | ForEach-Object {
        if ($_ -match '\s') { '"' + $_.Replace('"', '\\"') + '"' } else { $_ }
    }
    $startInfo = New-Object System.Diagnostics.ProcessStartInfo
    $startInfo.FileName = $FilePath
    $startInfo.Arguments = $quotedArgs -join ' '
    $startInfo.UseShellExecute = $false
    $startInfo.CreateNoWindow = $true
    $startInfo.RedirectStandardOutput = $true
    $startInfo.RedirectStandardError = $true

    $proc = New-Object System.Diagnostics.Process
    $proc.StartInfo = $startInfo
    if (-not $proc.Start()) { throw "Could not start $FilePath" }
    $stdoutTask = $proc.StandardOutput.ReadToEndAsync()
    $stderrTask = $proc.StandardError.ReadToEndAsync()
    if (-not $proc.WaitForExit($TimeoutSeconds * 1000)) {
        $proc.Kill()
        $proc.WaitForExit()
        [System.IO.File]::WriteAllText($StdOutPath, $stdoutTask.Result)
        [System.IO.File]::WriteAllText($StdErrPath, $stderrTask.Result)
        throw "$([IO.Path]::GetFileName($FilePath)) exceeded $TimeoutSeconds seconds; its own process was stopped. See $StdOutPath and $StdErrPath"
    }
    $proc.WaitForExit()
    $stdout = $stdoutTask.GetAwaiter().GetResult()
    $stderr = $stderrTask.GetAwaiter().GetResult()
    [System.IO.File]::WriteAllText($StdOutPath, $stdout)
    [System.IO.File]::WriteAllText($StdErrPath, $stderr)
    return [pscustomobject]@{ ExitCode = $proc.ExitCode; StdOut = $stdout; StdErr = $stderr }
}

foreach ($Binary in @($InitDb, $PgCtl, $Psql, (Join-Path $PgBin "postgres.exe"))) {
    if (-not (Test-Path $Binary)) { throw "Required PostgreSQL binary not found: $Binary" }
}
$VersionOutput = & (Join-Path $PgBin "postgres.exe") --version
if ($LASTEXITCODE -ne 0 -or $VersionOutput -notmatch '\b19\.') {
    throw "Expected PostgreSQL 19 binaries in $PgBin; detected: $VersionOutput"
}
Write-Host "Using $VersionOutput"

if (Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue) {
    throw "Port $Port is already listening; refusing to use or alter that PostgreSQL instance."
}

Write-Host "Initializing temporary PG19 cluster at $DataDir (port $Port)..."
$ClusterInitialized = $false
$ServerStarted = $false
try {
    $initResult = Invoke-LocalProcess -FilePath $InitDb -ArgumentList @("-D", $DataDir, "-U", "postgres", "-A", "trust", "--encoding=UTF8", "--locale=C") -TimeoutSeconds 120 -StdOutPath $InitOut -StdErrPath $InitErr
    if ($initResult.ExitCode -ne 0) { throw "initdb failed (exit $($initResult.ExitCode)). See $InitOut and $InitErr" }
    if (-not (Test-Path (Join-Path $DataDir "PG_VERSION")) -or $initResult.StdOut -notmatch 'Success\. You can now start the database server') {
        throw "initdb did not produce a complete cluster. See $InitOut and $InitErr"
    }
    $ClusterInitialized = $true

    Add-Content -Path (Join-Path $DataDir "postgresql.conf") -Value "`nport = $Port`nlisten_addresses = '127.0.0.1'`nunix_socket_directories = ''`n"

    $ServerStarted = $true
    $startResult = Invoke-LocalProcess -FilePath $PgCtl -ArgumentList @("-D", $DataDir, "-l", $LogFile, "start", "-w", "-t", "45") -TimeoutSeconds 60 -StdOutPath $StartOut -StdErrPath $StartErr
    if ($startResult.ExitCode -ne 0) { throw "pg_ctl start failed (exit $($startResult.ExitCode)). Check $LogFile and $StartErr" }
    $ServerStarted = $true

    $BaseArgs = @("-h", "127.0.0.1", "-p", "$Port", "-U", "postgres", "-d", "postgres", "-v", "ON_ERROR_STOP=1")

    Write-Host "Applying 000_local_supabase_shim.sql..."
    & $Psql @BaseArgs -f $ShimSql
    if ($LASTEXITCODE -ne 0) { throw "Shim SQL failed" }

    foreach ($MigrationName in @("001_initial_schema.sql", "002_indexes_and_constraints.sql", "003_security_and_rls.sql", "004_database_functions.sql", "005_storage_policies.sql")) {
        $MigrationPath = Join-Path $MigrationsDir $MigrationName
        if (-not (Test-Path $MigrationPath)) { throw "Required migration is missing: $MigrationPath" }
        Write-Host "Applying $MigrationName..."
        & $Psql @BaseArgs -f $MigrationPath
        if ($LASTEXITCODE -ne 0) { throw "Migration $MigrationName failed" }
    }

    Write-Host "Running validate_schema_and_rls.sql..."
    & $Psql @BaseArgs -f $ValidationSql
    if ($LASTEXITCODE -ne 0) { throw "Validation suite failed" }

    Write-Host "ALL LOCAL PG19 MIGRATION AND VALIDATION CHECKS PASSED."
}
finally {
    $ShutdownConfirmed = -not $ServerStarted
    if ($ServerStarted -and $ClusterInitialized -and (Test-Path (Join-Path $DataDir "PG_VERSION"))) {
        try {
            $stopResult = Invoke-LocalProcess -FilePath $PgCtl -ArgumentList @("-D", $DataDir, "-m", "fast", "stop", "-w", "-t", "30") -TimeoutSeconds 40 -StdOutPath $StopOut -StdErrPath $StopErr
        } catch {
            $stopResult = [pscustomobject]@{ ExitCode = 1 }
            Write-Warning $_
        }
        if ($stopResult.ExitCode -ne 0) {
            Write-Warning "PostgreSQL did not confirm a clean stop. Preserving cluster data at $DataDir; inspect $StopOut and $StopErr before cleanup."
        } else {
            $ServerStarted = $false
            $ShutdownConfirmed = $true
        }
    }
    if ($ClusterInitialized -and $ShutdownConfirmed -and (Test-Path (Join-Path $DataDir "PG_VERSION"))) {
        Remove-Item -LiteralPath $DataDir -Recurse -Force
    } elseif (Test-Path $DataDir) {
        Write-Warning "Preserving incomplete/unverified temporary data at $DataDir. Inspect it before cleanup."
    }
}
