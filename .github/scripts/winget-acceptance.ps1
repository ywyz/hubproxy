param([ValidateSet('local', 'production')][string]$Target = 'local')
$ErrorActionPreference = 'Stop'
if ($env:RUNNER_ENVIRONMENT -ne 'github-hosted' -or $env:RUNNER_OS -ne 'Windows') {
    throw 'Run this acceptance test on a disposable GitHub-hosted Windows runner.'
}
$started = Get-Date
$evidence = New-Item (Join-Path $env:RUNNER_TEMP 'winget-evidence') -ItemType Directory -Force
$work = New-Item (Join-Path $env:RUNNER_TEMP ("winget-" + [guid]::NewGuid())) -ItemType Directory
$sourceName = "hubproxy-$env:GITHUB_RUN_ID-$env:GITHUB_RUN_ATTEMPT"
$base = if ($Target -eq 'local') { 'https://127.0.0.1:49333' } else { 'https://github.ywyz.tech' }

function Invoke-Recorded([string]$Program, [string[]]$Arguments, [int]$Timeout = 120, [int[]]$Allowed = @(0)) {
    $command = (Split-Path -Leaf $Program) + ' ' + ($Arguments -join ' ')
    Write-Host $command
    Add-Content "$evidence/commands.txt" "$(Get-Date -Format o) $command"
    $startInfo = [Diagnostics.ProcessStartInfo]::new($Program)
    $startInfo.WorkingDirectory = $PWD.ProviderPath
    $startInfo.UseShellExecute = $false
    $startInfo.CreateNoWindow = $true
    $startInfo.RedirectStandardOutput = $true
    $startInfo.RedirectStandardError = $true
    foreach ($argument in $Arguments) { $startInfo.ArgumentList.Add($argument) }
    $process = [Diagnostics.Process]::Start($startInfo)
    try {
        $stdout = $process.StandardOutput.ReadToEndAsync()
        $stderr = $process.StandardError.ReadToEndAsync()
        $timedOut = !$process.WaitForExit(1000 * $Timeout)
        if ($timedOut) {
            $process.Kill($true)
            $null = $process.WaitForExit(10000)
        }
        if (-not [Threading.Tasks.Task]::WaitAll([Threading.Tasks.Task[]]@($stdout, $stderr), 10000)) {
            throw "Output stream did not close after command exit: $command"
        }
        $result = $stdout.GetAwaiter().GetResult() + $stderr.GetAwaiter().GetResult()
        $code = $process.ExitCode
        Write-Host $result
        Add-Content "$evidence/commands.txt" @($result, "exit=$code timedOut=$timedOut")
        if ($timedOut) { throw "Command exceeded ${Timeout}s: $command" }
        if ($code -notin $Allowed) { throw "$command exited with $code" }
        return $result
    } finally {
        $process.Dispose()
    }
}

function Invoke-WinGet([string[]]$Arguments) {
    return Invoke-Recorded $winget $Arguments 180
}

function Confirm-Text([string]$Output, [string]$Expected) {
    if (-not $Output.Contains($Expected, [StringComparison]::OrdinalIgnoreCase)) {
        throw "Expected '$Expected' in WinGet output. Actual: $Output"
    }
}

function Test-Installer($Id, $Version, $URL, $Hash, $Extension) {
    $selection = @('--id', $Id, '--exact', '--version', $Version, '--architecture', 'x64', '--source', $sourceName)
    $show = Invoke-WinGet (@('show') + $selection + @('--disable-interactivity'))
    Confirm-Text $show $URL
    Confirm-Text $show $Hash
    if ($Id -eq 'PuTTY.PuTTY' -and $show.Contains("$base/$URL")) { throw "PuTTY was proxied: $show" }
    $dest = New-Item (Join-Path $work $Id) -ItemType Directory
    $null = Invoke-WinGet (@('download') + $selection + @('--download-directory', $dest.FullName, '--accept-package-agreements', '--accept-source-agreements', '--disable-interactivity'))
    $files = @(Get-ChildItem -LiteralPath $dest -File -Recurse -Filter "*.$Extension")
    if ($files.Count -ne 1) { throw "Expected one $Extension download for $Id, found $($files.Count)" }
    $actual = (Get-FileHash -Algorithm SHA256 -LiteralPath $files[0].FullName).Hash
    Add-Content "$evidence/downloads.txt" "$Id $Version $actual $URL"
    if ($actual -ne $Hash) { throw "Expected $Hash for $Id, got $actual" }
    return $files[0].FullName
}

try {
    $winget = (Get-Command winget.exe -ErrorAction SilentlyContinue).Source
    if (-not $winget) {
        $winget = Join-Path (Get-AppxPackage Microsoft.DesktopAppInstaller).InstallLocation 'winget.exe'
    }
    $null = Invoke-WinGet @('--info')
    if ($Target -eq 'local') {
        $archive = Join-Path $work 'fixture.tar.gz'
        $head = (Invoke-Recorded 'git.exe' @('-C','acceptance-upstream','rev-parse','HEAD')).Trim()
        if ($head -ne $env:CATALOG_COMMIT) { throw "Expected pinned sample $env:CATALOG_COMMIT, got $head" }
        # Archive the three materialized sparse-checkout directories. git archive
        # on this partial clone can fetch promised objects outside the sample.
        $prefix = "winget-pkgs-$head"
        foreach ($path in @('manifests/j/jqlang/jq/1.8.1','manifests/j/jqlang/jq/1.8.2','manifests/p/PuTTY/PuTTY/0.83.0.0')) {
            $out = New-Item "$work/$prefix/$path" -ItemType Directory -Force
            Get-ChildItem -LiteralPath "acceptance-upstream/$path" -File -Filter '*.yaml' | Copy-Item -Destination $out
        }
        $null = Invoke-Recorded 'tar.exe' @('-czf',$archive,'-C',$work.FullName,$prefix)
        $env:HUBPROXY_WINGET_DATA_DIR = Join-Path $work 'catalog'
        $env:HUBPROXY_WINGET_PUBLIC_BASE = $base
        $env:HUBPROXY_WINGET_SYNC_INTERVAL = '24h'
        $env:SERVER_HOST = '127.0.0.1'
        $env:SERVER_PORT = '49332'
        $env:CONFIG_PATH = Join-Path $env:GITHUB_WORKSPACE 'src/config.toml'
        $exe = Join-Path $env:RUNNER_TEMP 'hubproxy.exe'
        $null = Invoke-Recorded $exe @('winget-import','-dir',$env:HUBPROXY_WINGET_DATA_DIR,'-commit',$env:CATALOG_COMMIT,'-archive',$archive)
        $server = Start-Process $exe -WorkingDirectory $work -WindowStyle Hidden -PassThru -RedirectStandardOutput "$evidence/service.log" -RedirectStandardError "$evidence/service.err"
        $certFile = Join-Path $work 'runner.cer'
        $proxy = Start-Process "$env:RUNNER_TEMP/winget-https.exe" -ArgumentList ('"' + $certFile + '"') -WindowStyle Hidden -PassThru -RedirectStandardError "$evidence/tls.err"
        for ($i = 0; $i -lt 100 -and !(Test-Path -LiteralPath $certFile); $i++) { Start-Sleep -Milliseconds 100 }
        $null = Invoke-Recorded 'certutil.exe' @('-f','-addstore','Root',$certFile) 30
        $certificate = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($certFile)
        $ready = Invoke-RestMethod "$base/ready" -ConnectionTimeoutSeconds 5 -OperationTimeoutSeconds 10 -MaximumRetryCount 6 -RetryIntervalSec 1
        if (-not $ready.ready) { throw 'Service readiness check failed' }
    }
    $deadline = (Get-Date).AddMinutes(2)
    do {
        $status = Invoke-RestMethod "$base/winget/status" -ConnectionTimeoutSeconds 5 -OperationTimeoutSeconds 15
        if ($status.packages -gt 0) { break }
        if ($status.lastError -or (Get-Date) -ge $deadline) {
            throw "Catalog did not become available: $($status | ConvertTo-Json -Compress)"
        }
        Start-Sleep -Seconds 1
    } while ($true)
    $status | ConvertTo-Json -Depth 8 | Set-Content "$evidence/catalog.json"
    if ($Target -eq 'local' -and ($status.commit -ne $env:CATALOG_COMMIT -or $status.packages -ne 2 -or $status.versions -ne 3)) {
        throw "Unexpected fixture snapshot: $($status | ConvertTo-Json -Compress)"
    }
    $null = Invoke-WinGet @('source','add','--name',$sourceName,'--arg',"$base/winget",'--type','Microsoft.Rest','--accept-source-agreements','--disable-interactivity')
    $added = $true
    Confirm-Text (Invoke-WinGet @('search','--source',$sourceName,'jq','--accept-source-agreements','--disable-interactivity')) 'jqlang.jq'
    $versions = Invoke-WinGet @('show','--id','jqlang.jq','-e','--source',$sourceName,'--versions','--disable-interactivity')
    Confirm-Text $versions '1.8.1'
    Confirm-Text $versions '1.8.2'

    # Independent expectations from the x64 entries of the official installer
    # YAML in CATALOG_COMMIT (also used for the production acceptance run).
    $jq = 'https://github.com/jqlang/jq/releases/download/jq-1.8.2/jq-windows-amd64.exe'
    $jqHash = 'A6FC67FEDAF9128A3309A1E2EBB8B986AECCF70122EE46D2CB4849E423F0C627'
    $null = Test-Installer 'jqlang.jq' '1.8.2' "$base/$jq" $jqHash 'exe'
    $puttyMSI = Test-Installer 'PuTTY.PuTTY' '0.83.0.0' 'https://the.earth.li/~sgtatham/putty/0.83/w64/putty-64bit-0.83-installer.msi' 'AA8E5036D973688F1E8622FBE9AB22E037346E0DEF0197BF5E7CDF37DA4E223D' 'msi'
    if ($Target -eq 'local') {
        $requests = Get-Content "$evidence/service.log" -Raw
        Confirm-Text $requests "/$jq"
        if ($requests.Contains('/https://the.earth.li/')) { throw 'Unexpected proxied PuTTY download' }
        # Install through Windows Installer directly, so source tracking from
        # a previous WinGet install cannot explain the installed-package match.
        $productCode = '{ED41CD4E-33BB-400C-AB20-B09388DC83EF}'
        $arp = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\$productCode"
        if (Test-Path -LiteralPath $arp) {
            Add-Content "$evidence/installed.txt" "Runner already contains the official PuTTY MSI product $productCode."
        } else {
            $null = Invoke-Recorded 'msiexec.exe' @('/i',$puttyMSI,'/qn','/norestart','/L*v',"$evidence/putty-msi.log") 180 @(0,3010)
        }
        $entry = Get-ItemProperty -LiteralPath $arp
        Add-Content "$evidence/installed.txt" "$productCode | $($entry.DisplayName) | $($entry.DisplayVersion)"
        $puttyMatch = Invoke-WinGet @('list','--id','PuTTY.PuTTY','-e','--source',$sourceName,'--disable-interactivity')
        Confirm-Text $puttyMatch 'PuTTY.PuTTY'
        Confirm-Text $puttyMatch '0.83'
        $null = Invoke-WinGet @('install','--id','jqlang.jq','-e','--version','1.8.1','--architecture','x64','--scope','user','--source',$sourceName,'--accept-package-agreements','--disable-interactivity')
        $installed = @('list','--id','jqlang.jq','-e','--scope','user','--source',$sourceName,'--disable-interactivity')
        Confirm-Text (Invoke-WinGet $installed) '1.8.1'
        # The fixture source contains only jq and PuTTY. The VM is discarded.
        $null = Invoke-WinGet @('upgrade','--all','--source',$sourceName,'--accept-package-agreements','--disable-interactivity')
        Confirm-Text (Invoke-WinGet $installed) '1.8.2'
        $packageDir = Join-Path $env:LOCALAPPDATA 'Microsoft/WinGet/Packages'
        $jqFiles = @(Get-ChildItem "$packageDir/jqlang.jq_*" -Directory | Get-ChildItem -File -Recurse -Filter '*.exe' |
            Where-Object { (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash -eq $jqHash })
        if ($jqFiles.Count -ne 1) { throw 'Upgraded user installation does not contain the official jq 1.8.2 x64 executable' }
        $jqVersion = (Invoke-Recorded $jqFiles[0].FullName @('--version') 30).Trim()
        Confirm-Text $jqVersion 'jq-1.8.2'
        Add-Content "$evidence/downloads.txt" "Installed and upgraded: $jqVersion $jqHash"
    }
} catch {
    Add-Content "$evidence/failure.txt" ($_ | Out-String)
    foreach ($logDir in @("$env:LOCALAPPDATA/Packages/Microsoft.DesktopAppInstaller_8wekyb3d8bbwe/LocalState/DiagOutputDir", "$env:LOCALAPPDATA/Microsoft/WinGet/DiagOutputDir")) {
        Get-ChildItem -LiteralPath $logDir -Filter '*.log' -File -ErrorAction SilentlyContinue |
            Where-Object LastWriteTime -ge $started | Copy-Item -Destination $evidence
    }
    throw
} finally {
    if ($added) { $null = Invoke-WinGet @('source','remove','--name',$sourceName,'--disable-interactivity') }
    if ($proxy -and !$proxy.HasExited) { $proxy.Kill() }
    if ($server -and !$server.HasExited) { $server.Kill() }
    if ($certificate) { Remove-Item -LiteralPath ("Cert:\LocalMachine\Root\" + $certificate.Thumbprint) }
}
