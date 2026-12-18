[CmdletBinding()]
param(
    [ValidateSet('Preview', 'Release')]
    [string]$Mode = 'Preview',
    [string]$OutputRoot,
    [Alias('AllowTrackedDirtyPreview')]
    [switch]$AllowDirtyPreview,
    [switch]$SkipInstaller,
    [string]$SigningThumbprint,
    [string]$SignToolPath,
    [string]$TimestampUrl
)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'code-signing.ps1')

function Assert-ChildPath {
    param(
        [Parameter(Mandatory = $true)][string]$Candidate,
        [Parameter(Mandatory = $true)][string]$Parent
    )

    $candidateFull = [IO.Path]::GetFullPath($Candidate)
    $parentFull = [IO.Path]::GetFullPath($Parent).TrimEnd('\')
    if (-not $candidateFull.StartsWith($parentFull + '\', [StringComparison]::OrdinalIgnoreCase)) {
        throw "Refusing to operate outside the expected root: $candidateFull"
    }
}

function Invoke-DotNet {
    param([Parameter(ValueFromRemainingArguments = $true)][string[]]$Arguments)

    & dotnet @Arguments
    if ($LASTEXITCODE -ne 0) { throw "dotnet failed with exit code $LASTEXITCODE" }
}

function Format-ChildArgument {
    param([Parameter(Mandatory = $true)][string]$Value)

    '"' + [regex]::Replace([regex]::Replace($Value, '(\\*)"', '$1$1\"'), '(\\+)$', '$1$1') + '"'
}

function Start-WindowsPowerShellFile {
    param(
        [Parameter(Mandatory = $true)][string]$Executable,
        [Parameter(Mandatory = $true)][string]$ScriptPath,
        [Parameter(Mandatory = $true)][string]$ResultsPath,
        [Parameter(Mandatory = $true)][string]$WorkingDirectory
    )

    $psi = [Diagnostics.ProcessStartInfo]::new()
    $psi.FileName = $Executable
    $psi.WorkingDirectory = $WorkingDirectory
    $arguments = @('-NoLogo', '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', $ScriptPath, '-ResultsPath', $ResultsPath)
    $psi.Arguments = (($arguments | ForEach-Object { Format-ChildArgument -Value $_ }) -join ' ')
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    # 从 PowerShell 7 (pwsh) 调用时隔离 PSModulePath，确保 5.1 子进程加载系统内置模块。
    $psi.EnvironmentVariables['PSModulePath'] = "$env:SystemRoot\System32\WindowsPowerShell\v1.0\Modules;$env:ProgramFiles\WindowsPowerShell\Modules"

    $process = [Diagnostics.Process]::new()
    $process.StartInfo = $psi
    try {
        if (-not $process.Start()) { throw "Failed to start $ScriptPath." }
        return [pscustomobject]@{
            Process = $process
            Stdout = $process.StandardOutput.ReadToEndAsync()
            Stderr = $process.StandardError.ReadToEndAsync()
            Disposed = $false
        }
    }
    catch {
        $process.Dispose()
        throw
    }
}

function Wait-WindowsPowerShellFile {
    param([Parameter(Mandatory = $true)]$Handle)

    $process = $Handle.Process
    try {
        $process.WaitForExit()
        $Handle.Stdout.Wait()
        $Handle.Stderr.Wait()
        return [pscustomobject]@{
            ExitCode = $process.ExitCode
            Stdout = $Handle.Stdout.Result
            Stderr = $Handle.Stderr.Result
        }
    }
    finally {
        $Handle.Disposed = $true
        $process.Dispose()
    }
}

function Stop-WindowsPowerShellFile {
    param($Handle)

    if ($null -eq $Handle -or $Handle.Disposed -or $null -eq $Handle.Process) { return }
    try {
        if (-not $Handle.Process.HasExited) { $Handle.Process.Kill() }
    }
    catch {}
    try { $Handle.Process.Dispose() } catch {}
    $Handle.Disposed = $true
}

function Invoke-Git {
    param([Parameter(ValueFromRemainingArguments = $true)][string[]]$Arguments)

    $output = & git -C $script:solutionRoot @Arguments
    if ($LASTEXITCODE -ne 0) { throw "git failed with exit code ${LASTEXITCODE}: git $($Arguments -join ' ')" }
    return $output
}

function Assert-PreviewSourcePathAllowed {
    param([Parameter(Mandatory = $true)][string]$Path)

    $normalized = $Path.Replace('\', '/')
    $allowed =
        $normalized -match '^SteamSentinel\.(App|ArchiveWorker|Broker|Core|SelfTest)/.+\.cs$' -or
        $normalized -match '^SteamSentinel\.(App|SelfTest)/.+\.xaml$' -or
        $normalized -match '^SteamSentinel\.(App|ArchiveWorker|Broker|Core|SelfTest)/[^/]+\.csproj$' -or
        $normalized -match '^SteamSentinel\.(App|ArchiveWorker|Broker|Core|SelfTest)/packages\.lock\.json$' -or
        $normalized -eq 'SteamSentinel.SelfTest/app.manifest' -or
        $normalized -match '^SteamSentinel\.Core/Telemetry/[^/]+\.cer$' -or
        $normalized -match '^SteamSentinel.Core/Reporting/(PresentationMessages|StatusMessages)(\.zh-Hans)?\.resx$' -or
        $normalized -eq 'Directory.Build.props' -or
        $normalized -eq 'global.json' -or
        $normalized -eq '.editorconfig' -or
        $normalized -match '^docs/[^/]+\.md$' -or
        $normalized -match '^scripts/[^/]+\.ps1$' -or
        $normalized -match '^native/[^/]+\.(cpp|h|rc|manifest)$' -or
        $normalized -eq 'scripts/check_localization_resources.py' -or
        $normalized -eq 'installer/ChineseSimplified.isl' -or
        $normalized -eq 'installer/MachineStateBootstrap.cs' -or
        $normalized -eq 'installer/PayloadMaintenance.cs' -or
        $normalized -eq 'installer/SetupHelperMain.cs' -or
        $normalized -eq 'scripts/build-setup-helper.ps1' -or
        ($normalized -match '^cloud/SteamSentinel\.CloudHub/.+' -and
         $normalized -notmatch '(^|/)\.\.(/|$)' -and
         $normalized -notmatch '(^|/)\.env(\.|$)' -and
         $normalized -notmatch '\.(pfx|p12|key|pem|user|exe|dll)$') -or
        $normalized -match '^\.github/workflows/[^/]+\.(yml|yaml)$'
    if (-not $allowed) {
        throw "Dirty Preview refuses added file outside the source allowlist: $Path"
    }
}

function Get-WorktreeSnapshotTree {
    param([Parameter(Mandatory = $true)][string]$TemporaryIndexPath)

    $oldIndex = $env:GIT_INDEX_FILE
    try {
        $env:GIT_INDEX_FILE = $TemporaryIndexPath
        Invoke-Git read-tree HEAD | Out-Null
        Invoke-Git -Arguments @('add', '-A', '--', '.') | Out-Null
        $addedPaths = @(Invoke-Git -c core.quotepath=false diff --cached --name-only --diff-filter=A --)
        foreach ($path in $addedPaths) { Assert-PreviewSourcePathAllowed -Path $path }
        return (Invoke-Git write-tree).Trim()
    }
    finally {
        if ($null -eq $oldIndex) { Remove-Item Env:GIT_INDEX_FILE -ErrorAction SilentlyContinue }
        else { $env:GIT_INDEX_FILE = $oldIndex }
    }
}

function Assert-UntrackedPreviewAllowlist {
    $untracked = @(& git -C $script:solutionRoot -c core.quotepath=false ls-files --others --exclude-standard)
    if ($LASTEXITCODE -ne 0) { throw "Unable to enumerate untracked files ($LASTEXITCODE)." }
    foreach ($path in $untracked) { Assert-PreviewSourcePathAllowed -Path $path }
}

function Write-Utf8Lines {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][string[]]$Lines
    )

    [IO.File]::WriteAllLines($Path, $Lines, [Text.UTF8Encoding]::new($false))
}

function Assert-SelfContainedRuntime {
    param(
        [Parameter(Mandatory = $true)][string]$Root,
        [Parameter(Mandatory = $true)][string[]]$Applications,
        [Parameter(Mandatory = $true)][string]$ExpectedVersion
    )

    $configurations = @()
    $needsWpf = $false
    $needsWindowsForms = $false
    foreach ($application in $Applications) {
        $executable = Join-Path $Root ($application + '.exe')
        $configPath = Join-Path $Root ($application + '.runtimeconfig.json')
        if (-not (Test-Path -LiteralPath $executable -PathType Leaf) -or
            -not (Test-Path -LiteralPath $configPath -PathType Leaf)) {
            throw "Native apphost or runtime configuration is missing: $application"
        }
        $options = (Get-Content -LiteralPath $configPath -Raw -Encoding UTF8 | ConvertFrom-Json).runtimeOptions
        $expectedNames = @('Microsoft.NETCore.App')
        if ($application -ne 'SteamSentinel.ArchiveWorker') {
            $expectedNames += 'Microsoft.WindowsDesktop.App'
            if ($application -eq 'SteamSentinel.Broker') { $needsWindowsForms = $true }
            else { $needsWpf = $true }
        }
        $included = @($options.includedFrameworks)
        if ($null -ne $options.framework -or $null -ne $options.frameworks -or
            $included.Count -ne $expectedNames.Count) {
            throw "Runtime configuration is not the expected self-contained deployment: $application"
        }
        foreach ($name in $expectedNames) {
            $matches = @($included | Where-Object name -eq $name)
            if ($matches.Count -ne 1 -or $matches[0].version -ne $ExpectedVersion) {
                throw "Unexpected bundled framework for ${application}: $name must be $ExpectedVersion."
            }
        }
        $configurations += [ordered]@{
            application = $application
            includedFrameworks = @($included | ForEach-Object { [ordered]@{ name = $_.name; version = $_.version } })
        }
    }

    $runtimeFiles = @('System.Private.CoreLib.dll', 'hostfxr.dll', 'hostpolicy.dll')
    if ($needsWpf) { $runtimeFiles += 'PresentationFramework.dll' }
    if ($needsWindowsForms) { $runtimeFiles += 'System.Windows.Forms.dll' }
    $versionPattern = '^' + [Regex]::Escape($ExpectedVersion) + '($|[ +\-])'
    $binaries = @()
    foreach ($relative in $runtimeFiles) {
        $file = Get-Item -LiteralPath (Join-Path $Root $relative)
        if ($file.PSIsContainer -or ($file.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
            $file.VersionInfo.ProductVersion -notmatch $versionPattern) {
            throw "Bundled runtime file has an unexpected servicing version: $relative"
        }
        $binaries += [ordered]@{
            path = $relative
            productVersion = $file.VersionInfo.ProductVersion
            fileVersion = $file.VersionInfo.FileVersion
            sha256 = (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash
        }
    }
    # coreclr uses a native build number, not the semantic servicing version.
    $coreClr = Get-Item -LiteralPath (Join-Path $Root 'coreclr.dll')
    $coreLib = Get-Item -LiteralPath (Join-Path $Root 'System.Private.CoreLib.dll')
    $nativeVersion = ($coreClr.VersionInfo.FileVersion -split ' ')[0].Replace(',', '.')
    if ($coreClr.PSIsContainer -or ($coreClr.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
        $nativeVersion -ne $coreLib.VersionInfo.FileVersion) {
        throw 'Bundled coreclr and System.Private.CoreLib build versions differ.'
    }
    $binaries += [ordered]@{
        path = 'coreclr.dll'
        productVersion = $coreClr.VersionInfo.ProductVersion
        fileVersion = $coreClr.VersionInfo.FileVersion
        sha256 = (Get-FileHash -LiteralPath $coreClr.FullName -Algorithm SHA256).Hash
    }
    return [ordered]@{ expectedVersion = $ExpectedVersion; configurations = $configurations; binaries = $binaries }
}

$solutionRoot = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
$workspaceRoot = (Resolve-Path -LiteralPath (Join-Path $solutionRoot '..\..')).Path
$propsPath = Join-Path $solutionRoot 'Directory.Build.props'
[xml]$props = Get-Content -LiteralPath $propsPath -Raw -Encoding UTF8
$version = [string]$props.Project.PropertyGroup.VersionPrefix
$runtimeFrameworkVersion = [string]$props.Project.PropertyGroup.SteamSentinelRuntimeFrameworkVersion
$startupMode = [string]$props.Project.PropertyGroup.SteamSentinelStartupMode
$targetFramework = [string]$props.Project.PropertyGroup.TargetFramework
$minimumSelfTests = [int]$props.Project.PropertyGroup.SteamSentinelMinimumSelfTests
if ($version -notmatch '^\d+\.\d+\.\d+$') {
    throw "Directory.Build.props has an invalid VersionPrefix: $version"
}
if ($runtimeFrameworkVersion -notmatch '^\d+\.\d+\.\d+$') { throw 'A fixed servicing runtime version is required.' }
if ($startupMode -ne 'unified') { throw 'The release build requires the unified native startup contract.' }
if ($minimumSelfTests -lt 2348) { throw 'SteamSentinelMinimumSelfTests cannot be below the 0.3.0 acceptance baseline of 2348.' }

$expectedSdk = [string]((Get-Content -LiteralPath (Join-Path $solutionRoot 'global.json') -Raw -Encoding UTF8 | ConvertFrom-Json).sdk.version)
$actualSdk = (& dotnet --version).Trim()
if ($LASTEXITCODE -ne 0 -or $actualSdk -ne $expectedSdk) {
    throw "The pinned .NET SDK is required (expected $expectedSdk; actual $actualSdk)."
}

$isPublicRelease = $Mode -eq 'Release'
if ($isPublicRelease -and $SkipInstaller) {
    throw 'Release mode cannot omit the installer. Use Preview mode for development artifacts.'
}
if ($isPublicRelease -and $AllowDirtyPreview) {
    throw 'Release mode never accepts a dirty working tree.'
}
if (-not [string]::IsNullOrWhiteSpace($TimestampUrl) -and [string]::IsNullOrWhiteSpace($SigningThumbprint)) {
    throw 'A timestamp URL is meaningful only when a signing certificate is explicitly selected.'
}

$commit = (Invoke-Git rev-parse 'HEAD^{commit}').Trim()
$shortCommit = (Invoke-Git rev-parse --short=12 HEAD).Trim()
$commitTime = (Invoke-Git show -s '--format=%cI' HEAD).Trim()
$statusLines = @(Invoke-Git status --porcelain=v1 --untracked-files=all)
$isDirty = $statusLines.Count -gt 0
$tag = "v$version"

if ($isPublicRelease) {
    if ($isDirty) { throw 'Release mode requires a completely clean working tree, including untracked files.' }
    $exactTag = (Invoke-Git describe --tags --exact-match --match $tag HEAD).Trim()
    if ($exactTag -ne $tag) { throw "HEAD must be exactly at $tag." }
    $tagType = (Invoke-Git cat-file -t "refs/tags/$tag").Trim()
    if ($tagType -ne 'tag') { throw "Public release tag $tag must be an annotated tag." }
    & git -C $solutionRoot tag -v $tag
    if ($LASTEXITCODE -ne 0) { throw "Public release tag $tag is not cryptographically verified." }
}
elseif ($isDirty -and -not $AllowDirtyPreview) {
    throw 'The working tree is dirty. Commit it, or explicitly use -AllowDirtyPreview for a provenance-labelled preview.'
}
if ($isDirty) { Assert-UntrackedPreviewAllowlist }

if ([string]::IsNullOrWhiteSpace($OutputRoot)) {
    $OutputRoot = if ($isPublicRelease) {
        Join-Path $workspaceRoot 'outputs\releases'
    }
    else {
        Join-Path $workspaceRoot 'previews'
    }
}
$OutputRoot = [IO.Path]::GetFullPath($OutputRoot)
$solutionRootPrefix = $solutionRoot.TrimEnd('\') + '\'
if ($OutputRoot.TrimEnd('\') -eq $solutionRoot.TrimEnd('\') -or
    $OutputRoot.StartsWith($solutionRootPrefix, [StringComparison]::OrdinalIgnoreCase)) {
    throw 'The release output root must be outside the source repository.'
}
$volumeRoot = [IO.Path]::GetPathRoot($OutputRoot).TrimEnd('\')
if ($OutputRoot.TrimEnd('\') -eq $volumeRoot) {
    throw 'A volume root cannot be used as the release output root.'
}
New-Item -ItemType Directory -Path $OutputRoot -Force | Out-Null
$outputRootItem = Get-Item -LiteralPath $OutputRoot
if ($outputRootItem.Attributes -band [IO.FileAttributes]::ReparsePoint) {
    throw 'The release output root must not be a reparse point.'
}

$stageRoot = Join-Path $OutputRoot ('.staging-' + [Guid]::NewGuid().ToString('N'))
$workRoot = Join-Path $stageRoot '_work'
$sourceExtractRoot = Join-Path $workRoot 'source'
$runtimeStage = Join-Path $workRoot 'runtime'
$temporaryIndex = Join-Path $workRoot 'snapshot.index'
New-Item -ItemType Directory -Path $stageRoot, $workRoot, $sourceExtractRoot, $runtimeStage -Force | Out-Null
Assert-ChildPath $stageRoot $OutputRoot

$completed = $false
try {
    if ($isDirty) {
        $sourceTree = Get-WorktreeSnapshotTree -TemporaryIndexPath $temporaryIndex
    }
    else {
        $sourceTree = (Invoke-Git rev-parse 'HEAD^{tree}').Trim()
    }
    $treeShort = $sourceTree.Substring(0, 12)

    if ($isPublicRelease) {
        $buildChannel = 'release'
        $buildId = "$commit.release"
        $artifactVersion = $version
        $bundleName = "SteamSentinel-$version-release-$shortCommit"
    }
    elseif ($isDirty) {
        $buildChannel = 'dirty.preview'
        $buildId = "$commit.dirty.preview.$treeShort"
        $artifactVersion = "$version-preview-$shortCommit-dirty-$treeShort"
        $bundleName = "SteamSentinel-$artifactVersion"
    }
    else {
        $buildChannel = 'preview'
        $buildId = "$commit.preview"
        $artifactVersion = "$version-preview-$shortCommit"
        $bundleName = "SteamSentinel-$artifactVersion"
    }
    $buildIdentity = "$version+$buildId"
    $finalBundlePath = Join-Path $OutputRoot $bundleName
    Assert-ChildPath $finalBundlePath $OutputRoot
    if (Test-Path -LiteralPath $finalBundlePath) {
        throw "Output already exists; immutable artifacts are never overwritten: $finalBundlePath"
    }

    $packageName = "SteamSentinel-$artifactVersion-win-x64"
    $packageDir = Join-Path $stageRoot $packageName
    $archivePath = Join-Path $stageRoot ($packageName + '.zip')
    $sourceArchivePath = Join-Path $stageRoot "SteamSentinel-$artifactVersion-source.zip"
    $setupPath = Join-Path $stageRoot "SteamSentinel-$artifactVersion-setup.exe"
    $checksumPath = Join-Path $stageRoot "SteamSentinel-$artifactVersion-RELEASE-SHA256.txt"
    $metadataPath = Join-Path $stageRoot 'RELEASE-METADATA.json'
    $selfTestPath = Join-Path $stageRoot 'SELFTEST-RESULTS.json'
    $installerTestPath = Join-Path $stageRoot 'INSTALLER-MAINTENANCE-RESULTS.json'
    $machineStateTestPath = Join-Path $stageRoot 'INSTALLER-MACHINE-STATE-RESULTS.json'
    $startupTestPath = Join-Path $stageRoot 'UNIFIED-STARTUP-RESULTS.json'
    $workerFirewallTestPath = Join-Path $stageRoot 'WORKER-FIREWALL-CONTRACT-RESULTS.json'
    $watchdogTestPath = Join-Path $stageRoot 'WATCHDOG-RESULTS.json'
    $findingPriorityTestPath = Join-Path $stageRoot 'FINDING-PRIORITY-UI-RESULTS.json'
    New-Item -ItemType Directory -Path $packageDir -Force | Out-Null

    & git -C $solutionRoot archive --format=zip --prefix=SteamSentinel/ -o $sourceArchivePath $sourceTree
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $sourceArchivePath -PathType Leaf)) {
        throw 'git archive failed to create the exact source snapshot.'
    }

    Add-Type -AssemblyName System.IO.Compression.FileSystem
    [IO.Compression.ZipFile]::ExtractToDirectory($sourceArchivePath, $sourceExtractRoot)
    $snapshotRoot = Join-Path $sourceExtractRoot 'SteamSentinel'
    if (-not (Test-Path -LiteralPath (Join-Path $snapshotRoot 'SteamSentinel.slnx') -PathType Leaf)) {
        throw 'The source archive did not contain the expected repository root.'
    }

    [xml]$snapshotProps = Get-Content -LiteralPath (Join-Path $snapshotRoot 'Directory.Build.props') -Raw -Encoding UTF8
    if ([string]$snapshotProps.Project.PropertyGroup.VersionPrefix -ne $version -or
        [string]$snapshotProps.Project.PropertyGroup.SteamSentinelRuntimeFrameworkVersion -ne $runtimeFrameworkVersion -or
        [string]$snapshotProps.Project.PropertyGroup.SteamSentinelStartupMode -ne $startupMode -or
        [string]$snapshotProps.Project.PropertyGroup.TargetFramework -ne $targetFramework) {
        throw 'The source snapshot product/runtime versions differ from the selected build inputs.'
    }

    # These installer tests exercise real Windows handle/ACL semantics on inert, temporary
    # fixtures. They require an explicit administrator token; never substitute skipped tests.
    # PayloadMaintenance uses %TEMP%\SteamSentinel-InstallerTests-* with no registry writes,
    # whereas MachineStateBootstrap uses $snapshotRoot\artifacts\installer-machine-state-tests\*
    # and unique HKCU\Software\SteamSentinelMachineStateTests\<guid> keys, so both are isolated
    # and safe to run concurrently in separate Windows PowerShell 5.1 processes.
    $buildPrincipal = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
    if (-not $buildPrincipal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Run the release build elevated: mandatory installer file/ACL tests require an administrator token.'
    }
    $installerTestScript = Join-Path $snapshotRoot 'scripts\Test-InstallerPayloadMaintenance.ps1'
    $installerTestSource = Join-Path $snapshotRoot 'installer\PayloadMaintenance.cs'
    $installerTestScriptHash = (Get-FileHash -LiteralPath $installerTestScript -Algorithm SHA256).Hash
    $installerTestSourceHash = (Get-FileHash -LiteralPath $installerTestSource -Algorithm SHA256).Hash

    # Machine-state migration is a separate gate: never infer permission safety
    # from payload-retirement tests or from the application's self-test count.
    $machineStateTestScript = Join-Path $snapshotRoot 'scripts\Test-InstallerMachineState.ps1'
    $machineStateTestSource = Join-Path $snapshotRoot 'installer\MachineStateBootstrap.cs'
    $machineStateTestScriptHash = (Get-FileHash -LiteralPath $machineStateTestScript -Algorithm SHA256).Hash
    $machineStateTestSourceHash = (Get-FileHash -LiteralPath $machineStateTestSource -Algorithm SHA256).Hash

    $windowsPowerShell = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $installerHandle = $null
    $machineStateHandle = $null
    try {
        $installerHandle = Start-WindowsPowerShellFile -Executable $windowsPowerShell `
            -ScriptPath $installerTestScript -ResultsPath $installerTestPath -WorkingDirectory $snapshotRoot
        $machineStateHandle = Start-WindowsPowerShellFile -Executable $windowsPowerShell `
            -ScriptPath $machineStateTestScript -ResultsPath $machineStateTestPath -WorkingDirectory $snapshotRoot
        $installerRun = Wait-WindowsPowerShellFile -Handle $installerHandle
        $machineStateRun = Wait-WindowsPowerShellFile -Handle $machineStateHandle
    }
    finally {
        Stop-WindowsPowerShellFile -Handle $installerHandle
        Stop-WindowsPowerShellFile -Handle $machineStateHandle
    }

    if (-not [string]::IsNullOrEmpty($installerRun.Stdout)) { [Console]::Out.Write($installerRun.Stdout) }
    if (-not [string]::IsNullOrEmpty($installerRun.Stderr)) { [Console]::Error.Write($installerRun.Stderr) }
    if ($installerRun.ExitCode -ne 0 -or -not (Test-Path -LiteralPath $installerTestPath -PathType Leaf)) {
        throw "Mandatory installer maintenance tests failed (exit=$($installerRun.ExitCode))."
    }
    $installerTests = Get-Content -LiteralPath $installerTestPath -Raw -Encoding UTF8 | ConvertFrom-Json
    foreach ($field in @('schema','passed','failed','skipped','elapsedMs','sourceSha256','testScriptSha256',
        'powershell','productionRootTouched','vmOperated','testOnlyCompilationSymbol','tests')) {
        if ($null -eq $installerTests.PSObject.Properties[$field]) { throw "Installer test result missing $field." }
    }
    if ($installerTests.schema -ne 'SteamSentinel.InstallerPayloadMaintenanceTests/1' -or
        [int]$installerTests.passed -lt 56 -or [int]$installerTests.failed -ne 0 -or [int]$installerTests.skipped -ne 0 -or
        [long]$installerTests.elapsedMs -lt 0 -or @($installerTests.tests).Count -ne [int]$installerTests.passed -or
        @($installerTests.tests | Where-Object { $_.passed -ne $true }).Count -ne 0 -or
        $installerTests.sourceSha256 -ne $installerTestSourceHash -or $installerTests.testScriptSha256 -ne $installerTestScriptHash -or
        $installerTests.powershell -notlike '5.1.*' -or $installerTests.productionRootTouched -ne $false -or
        $installerTests.vmOperated -ne $false -or $installerTests.testOnlyCompilationSymbol -ne 'STEAMSENTINEL_INSTALLER_TESTS' -or
        (Get-FileHash -LiteralPath $installerTestSource -Algorithm SHA256).Hash -ne $installerTestSourceHash -or
        (Get-FileHash -LiteralPath $installerTestScript -Algorithm SHA256).Hash -ne $installerTestScriptHash) {
        throw 'Installer maintenance tests did not satisfy the zero-failure, zero-skip, source-bound gate.'
    }

    if (-not [string]::IsNullOrEmpty($machineStateRun.Stdout)) { [Console]::Out.Write($machineStateRun.Stdout) }
    if (-not [string]::IsNullOrEmpty($machineStateRun.Stderr)) { [Console]::Error.Write($machineStateRun.Stderr) }
    if ($machineStateRun.ExitCode -ne 0 -or -not (Test-Path -LiteralPath $machineStateTestPath -PathType Leaf)) {
        throw "Mandatory installer machine-state tests failed (exit=$($machineStateRun.ExitCode))."
    }
    $machineStateTests = Get-Content -LiteralPath $machineStateTestPath -Raw -Encoding UTF8 | ConvertFrom-Json
    foreach ($field in @('schema','passed','failed','skipped','elapsedMs','sourceSha256','testScriptSha256',
        'powershell','productionRootTouched','productionRegistryTouched','vmOperated','testOnlyCompilationSymbol','tests')) {
        if ($null -eq $machineStateTests.PSObject.Properties[$field]) { throw "Machine-state test result missing $field." }
    }
    if ($machineStateTests.schema -ne 'SteamSentinel.InstallerMachineStateTests/1' -or
        [int]$machineStateTests.passed -lt 43 -or [int]$machineStateTests.failed -ne 0 -or [int]$machineStateTests.skipped -ne 0 -or
        [long]$machineStateTests.elapsedMs -lt 0 -or @($machineStateTests.tests).Count -ne [int]$machineStateTests.passed -or
        @($machineStateTests.tests | Where-Object { $_.passed -ne $true }).Count -ne 0 -or
        $machineStateTests.sourceSha256 -ne $machineStateTestSourceHash -or $machineStateTests.testScriptSha256 -ne $machineStateTestScriptHash -or
        $machineStateTests.powershell -notlike '5.1.*' -or $machineStateTests.productionRootTouched -ne $false -or
        $machineStateTests.productionRegistryTouched -ne $false -or $machineStateTests.vmOperated -ne $false -or
        $machineStateTests.testOnlyCompilationSymbol -ne 'STEAMSENTINEL_INSTALLER_TESTS' -or
        (Get-FileHash -LiteralPath $machineStateTestSource -Algorithm SHA256).Hash -ne $machineStateTestSourceHash -or
        (Get-FileHash -LiteralPath $machineStateTestScript -Algorithm SHA256).Hash -ne $machineStateTestScriptHash) {
        throw 'Machine-state tests did not satisfy the zero-failure, zero-skip, source-bound gate.'
    }

    $signingProfile = Get-ReleaseSigningProfile -Thumbprint $SigningThumbprint `
        -SignToolPath $SignToolPath -TimestampUrl $TimestampUrl -RequirePublicTrust:$isPublicRelease
    & (Join-Path $snapshotRoot 'scripts\Test-WorkerFirewallContract.ps1') -ResultsPath $workerFirewallTestPath | Out-Host
    $workerFirewallTests = Get-Content -LiteralPath $workerFirewallTestPath -Raw -Encoding UTF8 | ConvertFrom-Json
    if ($workerFirewallTests.schema -ne 'SteamSentinel.WorkerFirewallContractTests/1' -or
        [int]$workerFirewallTests.passed -lt 20 -or [int]$workerFirewallTests.failed -ne 0 -or
        [int]$workerFirewallTests.skipped -ne 0 -or $workerFirewallTests.systemFirewallAccessed -ne $false) {
        throw 'Worker firewall contract tests did not satisfy the inert zero-failure gate.'
    }
    $solution = Join-Path $snapshotRoot 'SteamSentinel.slnx'
    $msbuildProperties = @(
        "-p:SteamSentinelSourceRevision=$commit",
        "-p:SteamSentinelBuildChannel=$buildChannel",
        "-p:SteamSentinelBuildId=$buildId",
        '-p:ContinuousIntegrationBuild=true',
        '-p:SelfContained=true',
        '-p:AppendRuntimeIdentifierToOutputPath=false',
        '-p:UseAppHost=true',
        '-p:CetCompat=true'
    )
    $nuget = 'https://api.nuget.org/v3/index.json'
    Invoke-DotNet restore $solution '--locked-mode' '--source' $nuget '-r' 'win-x64' `
        '-p:NuGetAudit=true' '-p:NuGetAuditMode=all' `
        @msbuildProperties
    $runtimePackRequests = @()
    foreach ($project in @('SteamSentinel.App', 'SteamSentinel.ArchiveWorker', 'SteamSentinel.Broker', 'SteamSentinel.SelfTest')) {
        $assets = Get-Content -LiteralPath (Join-Path $snapshotRoot "$project\obj\project.assets.json") -Raw -Encoding UTF8 | ConvertFrom-Json
        foreach ($framework in $assets.project.frameworks.PSObject.Properties) {
            foreach ($dependency in @($framework.Value.downloadDependencies)) {
                if ($null -eq $dependency -or
                    $dependency.name -notmatch '^Microsoft\.(NETCore|WindowsDesktop)\.App\.(Runtime|Host)\.win-x64$') { continue }
                if ($dependency.version -ne "[$runtimeFrameworkVersion, $runtimeFrameworkVersion]") {
                    throw "Restore requested an unexpected runtime pack: $project / $($dependency.name) / $($dependency.version)"
                }
                $runtimePackRequests += [ordered]@{ project = $project; name = $dependency.name; version = $dependency.version }
            }
        }
    }
    # Preserve the established test/Worker relative paths while giving every
    # executable a private runtime, without changing the host shared runtime.
    # The SDK rejects solution-level RID builds. SelfTest references the full
    # product graph (including App's Worker reference), so build that graph.
    Invoke-DotNet build (Join-Path $snapshotRoot 'SteamSentinel.SelfTest\SteamSentinel.SelfTest.csproj') `
        '-c' 'Release' '-r' 'win-x64' '--no-restore' @msbuildProperties
    $testedRuntimes = @()
    foreach ($entry in @(
        @('SteamSentinel.App', 'SteamSentinel'),
        @('SteamSentinel.ArchiveWorker', 'SteamSentinel.ArchiveWorker'),
        @('SteamSentinel.Broker', 'SteamSentinel.Broker'),
        @('SteamSentinel.SelfTest', 'SteamSentinel.SelfTest')
    )) {
        $testBin = Join-Path $snapshotRoot ($entry[0] + '\bin\Release\' + $targetFramework)
        $testedRuntimes += Assert-SelfContainedRuntime -Root $testBin -Applications @($entry[1]) -ExpectedVersion $runtimeFrameworkVersion
    }
    $selfTestExecutable = Join-Path $snapshotRoot ("SteamSentinel.SelfTest\bin\Release\$targetFramework\SteamSentinel.SelfTest.exe")
    & $selfTestExecutable '--results' $selfTestPath `
        '--watchdog-results' $watchdogTestPath `
        '--finding-priority-results' $findingPriorityTestPath
    if ($LASTEXITCODE -ne 0) { throw "Native SelfTest apphost failed with exit code $LASTEXITCODE" }

    if (-not (Test-Path -LiteralPath $selfTestPath -PathType Leaf)) {
        throw 'SelfTest did not create its machine-readable result.'
    }
    $selfTest = Get-Content -LiteralPath $selfTestPath -Raw -Encoding UTF8 | ConvertFrom-Json
    if ($null -eq $selfTest.PSObject.Properties['elapsedMs'] -or [long]$selfTest.elapsedMs -lt 0) {
        throw 'SelfTest result is missing a valid elapsedMs value.'
    }
    if ([int]$selfTest.failed -ne 0 -or [int]$selfTest.passed -lt $minimumSelfTests -or [int]$selfTest.skipped -ne 0) {
        throw "SelfTest baseline failed (passed=$($selfTest.passed), failed=$($selfTest.failed), skipped=$($selfTest.skipped))."
    }
    if ($selfTest.version -ne $version -or $selfTest.buildIdentity -ne $buildIdentity) {
        throw "SelfTest provenance mismatch (version=$($selfTest.version), buildIdentity=$($selfTest.buildIdentity))."
    }

    # Verify the merged watchdog and UI acceptance exported directly from the
    # single self-contained full run (zero duplicate execution).
    $focusedTests = @{}
    foreach ($focused in @(
        @{ Name = 'watchdog'; ResultPath = $watchdogTestPath; Minimum = 314 },
        @{ Name = 'finding-priority'; ResultPath = $findingPriorityTestPath; Minimum = 141 }
    )) {
        if (-not (Test-Path -LiteralPath $focused.ResultPath -PathType Leaf)) {
            throw "Focused acceptance did not write its result file: $($focused.Name)."
        }
        $focusedResult = Get-Content -LiteralPath $focused.ResultPath -Raw -Encoding UTF8 | ConvertFrom-Json
        foreach ($field in @('passed', 'failed', 'skipped', 'failures', 'version', 'buildIdentity')) {
            if ($null -eq $focusedResult.PSObject.Properties[$field]) { throw "Focused acceptance is missing $field : $($focused.Name)." }
        }
        if ([int]$focusedResult.passed -lt $focused.Minimum -or [int]$focusedResult.failed -ne 0 -or
            [int]$focusedResult.skipped -ne 0 -or @($focusedResult.failures).Count -ne 0 -or
            $focusedResult.version -ne $version -or $focusedResult.buildIdentity -ne $buildIdentity) {
            throw "Focused acceptance count or source identity mismatch: $($focused.Name)."
        }
        $focusedTests[$focused.Name] = [ordered]@{
            passed = [int]$focusedResult.passed; failed = 0; skipped = 0
            version = $version; buildIdentity = $buildIdentity
            resultsFile = [IO.Path]::GetFileName($focused.ResultPath)
            resultsSha256 = (Get-FileHash -LiteralPath $focused.ResultPath -Algorithm SHA256).Hash
        }
    }

    $publishArgs = @(
        '-c', 'Release', '-r', 'win-x64', '--self-contained', 'true', '--no-restore',
        '-p:PublishSingleFile=false', '-p:PublishTrimmed=false',
        '-p:DebugType=None', '-p:DebugSymbols=false'
    ) + $msbuildProperties
    Invoke-DotNet publish (Join-Path $snapshotRoot 'SteamSentinel.App\SteamSentinel.App.csproj') `
        @publishArgs '-o' $runtimeStage
    Invoke-DotNet publish (Join-Path $snapshotRoot 'SteamSentinel.ArchiveWorker\SteamSentinel.ArchiveWorker.csproj') `
        @publishArgs '-o' $runtimeStage
    Invoke-DotNet publish (Join-Path $snapshotRoot 'SteamSentinel.Broker\SteamSentinel.Broker.csproj') `
        @publishArgs '-o' $runtimeStage
    $publishedRuntime = Assert-SelfContainedRuntime -Root $runtimeStage `
        -Applications @('SteamSentinel', 'SteamSentinel.ArchiveWorker', 'SteamSentinel.Broker') -ExpectedVersion $runtimeFrameworkVersion
    $unifiedStartup = & (Join-Path $snapshotRoot 'scripts\build-unified-startup.ps1') `
        -PublishRoot $runtimeStage -BuildRoot (Join-Path $workRoot 'unified-startup') `
        -Version $version -BuildIdentity $buildIdentity -SourceRoot $snapshotRoot
    if ($unifiedStartup.schema -ne 'SteamSentinel.UnifiedStartup/1' -or
        $unifiedStartup.mode -ne 'unified' -or @($unifiedStartup.hosts).Count -ne 9) {
        throw 'Unified startup host construction did not return its verified manifest.'
    }

    $versionedAssemblies = @(
        'SteamSentinel.dll',
        'SteamSentinel.Core.dll',
        'SteamSentinel.ArchiveWorker.dll',
        'SteamSentinel.Broker.dll'
    )
    foreach ($relative in $versionedAssemblies) {
        $publishedAssembly = Join-Path $runtimeStage $relative
        if (-not (Test-Path -LiteralPath $publishedAssembly -PathType Leaf)) {
            throw "Published assembly is missing: $relative"
        }
        $versionInfo = (Get-Item -LiteralPath $publishedAssembly).VersionInfo
        if ($versionInfo.FileVersion -ne "$version.0" -or $versionInfo.ProductVersion -ne $buildIdentity) {
            throw "Published version mismatch for $relative (FileVersion=$($versionInfo.FileVersion); ProductVersion=$($versionInfo.ProductVersion))."
        }
    }

    Copy-Item -Path (Join-Path $runtimeStage '*') -Destination $packageDir -Recurse
    $signedProductFiles = @($unifiedStartup.hosts | ForEach-Object { $_.path }) + @(
        'SteamSentinel.dll', 'SteamSentinel.Core.dll',
        'SteamSentinel.ArchiveWorker.dll', 'SteamSentinel.Broker.dll')
    Sign-ReleaseFiles -Profile $signingProfile -Root $packageDir -RelativeFiles $signedProductFiles
    $signatureStatus = Write-ReleaseSigningInfo -Profile $signingProfile -Root $packageDir

    $packageAssets = Join-Path $packageDir 'SteamSentinel.App\Assets'
    New-Item -ItemType Directory -Path $packageAssets -Force | Out-Null
    Copy-Item -Path (Join-Path $snapshotRoot 'SteamSentinel.App\Assets\*') `
        -Destination $packageAssets -Recurse
    foreach ($name in @('README.md', 'CHANGELOG.md', 'LICENSE', 'NOTICE', 'THIRD-PARTY-NOTICES.md', 'LICENSE-STATUS.md')) {
        Copy-Item -LiteralPath (Join-Path $snapshotRoot $name) -Destination (Join-Path $packageDir $name)
    }
    $packageDocs = Join-Path $packageDir 'docs'
    New-Item -ItemType Directory -Path $packageDocs -Force | Out-Null
    Copy-Item -Path (Join-Path $snapshotRoot 'docs\*') -Destination $packageDocs -Recurse

    $dotnetRoot = Split-Path -Parent (Get-Command dotnet).Source
    Copy-Item -LiteralPath (Join-Path $dotnetRoot 'LICENSE.txt') -Destination (Join-Path $packageDir 'DOTNET-LICENSE.txt')
    Copy-Item -LiteralPath (Join-Path $dotnetRoot 'ThirdPartyNotices.txt') -Destination (Join-Path $packageDir 'DOTNET-THIRD-PARTY-NOTICES.txt')
    Copy-Item -LiteralPath (Join-Path $dotnetRoot "sdk\$actualSdk\Sdks\Microsoft.NET.Sdk.WindowsDesktop\THIRD-PARTY-NOTICES.TXT") `
        -Destination (Join-Path $packageDir 'WINDOWSDESKTOP-THIRD-PARTY-NOTICES.txt')

    $rules = Get-Content -LiteralPath (Join-Path $snapshotRoot 'SteamSentinel.Core\Rules\default-rules.json') -Raw -Encoding UTF8 | ConvertFrom-Json
    $builtAtUtc = [DateTimeOffset]::UtcNow.ToString('O')
    Write-Utf8Lines -Path (Join-Path $packageDir 'VERSION.txt') -Lines @(
        'Product=SteamSentinel',
        "Version=$version",
        "BuildIdentity=$buildIdentity",
        "BuildId=$buildId",
        "Commit=$commit",
        "SourceTree=$sourceTree",
        "Mode=$Mode",
        "Dirty=$isDirty",
        "Rules=$($rules.version)",
        "Runtime=win-x64 self-contained .NET $runtimeFrameworkVersion",
        "NETCoreRuntime=$runtimeFrameworkVersion",
        "WindowsDesktopRuntime=$runtimeFrameworkVersion",
        'StartupMode=unified',
        'StandardHostCetCompat=true',
        'CompatibilityHostCetCompat=false',
        'NativeLauncherRuntime=MSVC static /MT',
        'SelfTestHost=native-apphost self-contained',
        "Sdk=$actualSdk",
        "BuiltAtUtc=$builtAtUtc",
        "SignatureStatus=$signatureStatus"
    )

    $hashLines = Get-ChildItem -LiteralPath $packageDir -Recurse -File |
        Where-Object Name -ne 'SHA256SUMS.txt' |
        Sort-Object FullName |
        ForEach-Object {
            $relative = $_.FullName.Substring($packageDir.Length).TrimStart('\', '/')
            '{0} *{1}' -f (Get-FileHash -Algorithm SHA256 -LiteralPath $_.FullName).Hash, $relative
        }
    Write-Utf8Lines -Path (Join-Path $packageDir 'SHA256SUMS.txt') -Lines $hashLines
    $startupManifestHash = (Get-FileHash -LiteralPath (Join-Path $packageDir 'SHA256SUMS.txt') -Algorithm SHA256).Hash
    & (Join-Path $snapshotRoot 'scripts\Test-UnifiedStartup.ps1') -PublishRoot $packageDir -ResultsPath $startupTestPath | Out-Host
    if (-not (Test-Path -LiteralPath $startupTestPath -PathType Leaf)) {
        throw 'Unified startup tests did not produce a machine-readable result.'
    }
    $startupTests = Get-Content -LiteralPath $startupTestPath -Raw -Encoding UTF8 | ConvertFrom-Json
    if ($null -eq $startupTests.PSObject.Properties['passed'] -or [int]$startupTests.passed -lt 1 -or
        $null -eq $startupTests.PSObject.Properties['failed'] -or [int]$startupTests.failed -ne 0 -or
        $null -eq $startupTests.PSObject.Properties['skipped'] -or [int]$startupTests.skipped -ne 0 -or
        (Get-FileHash -LiteralPath (Join-Path $packageDir 'SHA256SUMS.txt') -Algorithm SHA256).Hash -ne $startupManifestHash) {
        throw 'Unified startup tests failed, skipped an acceptance check, or changed the signed payload manifest.'
    }
    Get-ChildItem -LiteralPath $stageRoot -Directory -Filter 'startup-fixtures-*' -ErrorAction SilentlyContinue | ForEach-Object {
        Assert-ChildPath $_.FullName $stageRoot
        Remove-Item -LiteralPath $_.FullName -Recurse -Force
    }
    $verifiedHashLines = Get-ChildItem -LiteralPath $packageDir -Recurse -File |
        Where-Object Name -ne 'SHA256SUMS.txt' |
        Sort-Object FullName |
        ForEach-Object {
            $relative = $_.FullName.Substring($packageDir.Length).TrimStart('\', '/')
            '{0} *{1}' -f (Get-FileHash -Algorithm SHA256 -LiteralPath $_.FullName).Hash, $relative
        }
    if (@(Compare-Object -ReferenceObject $hashLines -DifferenceObject $verifiedHashLines).Count -ne 0) {
        throw 'Unified startup tests changed, added or removed signed package payload files.'
    }
    [IO.Compression.ZipFile]::CreateFromDirectory(
        $packageDir,
        $archivePath,
        [IO.Compression.CompressionLevel]::Optimal,
        $true)

    if (-not $SkipInstaller) {
        $isccCandidates = @(
            (Get-Command ISCC.exe -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Source -ErrorAction SilentlyContinue),
            (Join-Path $env:LOCALAPPDATA 'Programs\Inno Setup 6\ISCC.exe'),
            'C:\Program Files (x86)\Inno Setup 6\ISCC.exe',
            'C:\Program Files\Inno Setup 6\ISCC.exe'
        ) | Where-Object { -not [string]::IsNullOrWhiteSpace($_) -and (Test-Path -LiteralPath $_ -PathType Leaf) }
        $iscc = $isccCandidates | Select-Object -First 1
        if ([string]::IsNullOrWhiteSpace($iscc)) {
            throw 'Inno Setup 6 compiler was not found. Use -SkipInstaller only for a development Preview.'
        }

        $setupHelperPath = Join-Path $workRoot 'setup-helper\SteamSentinel.SetupHelper.exe'
        $null = & (Join-Path $snapshotRoot 'scripts\build-setup-helper.ps1') -OutputPath $setupHelperPath -SourceRoot $snapshotRoot
        if ($null -ne $signingProfile) {
            Sign-ReleaseFiles -Profile $signingProfile -Root (Split-Path -Parent $setupHelperPath) -RelativeFiles @([IO.Path]::GetFileName($setupHelperPath))
        }
        $installerScript = Join-Path $snapshotRoot 'installer\SteamSentinel.iss'
        $signArgs = @(Get-InnoSigningArguments -Profile $signingProfile)
        if ($null -ne $signingProfile) {
            New-Item -ItemType Directory -Force -Path (Join-Path $stageRoot 'signing-cache\SteamSentinel') | Out-Null
        }
        & $iscc "/DPayloadDir=$packageDir" "/DOutputDir=$stageRoot" "/DAppVersion=$version" `
            "/DArtifactBaseName=SteamSentinel-$artifactVersion" "/DSetupHelperPath=$setupHelperPath" @signArgs $installerScript
        if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $setupPath -PathType Leaf)) {
            throw "Installer compilation failed with exit code $LASTEXITCODE"
        }
        if ($null -ne $signingProfile) {
            Assert-ReleaseSignature -Profile $signingProfile -Path $setupPath -DisplayName ([IO.Path]::GetFileName($setupPath)) | Out-Null
        }
    }

    $metadata = [ordered]@{
        schemaVersion = 1
        product = 'SteamSentinel'
        version = $version
        buildIdentity = $buildIdentity
        buildId = $buildId
        mode = $Mode
        preview = -not $isPublicRelease
        dirty = $isDirty
        commit = $commit
        commitTime = $commitTime
        sourceTree = $sourceTree
        exactTag = if ($isPublicRelease) { $tag } else { $null }
        sdk = $actualSdk
        runtime = 'win-x64'
        runtimeFrameworkVersion = $runtimeFrameworkVersion
        selfContained = $true
        unifiedStartup = $unifiedStartup
        unifiedStartupTests = $startupTests
        workerFirewallContractTests = $workerFirewallTests
        watchdogTests = $focusedTests['watchdog']
        findingPriorityUiTests = $focusedTests['finding-priority']
        runtimeVerification = [ordered]@{
            requestedDownloads = $runtimePackRequests
            tested = $testedRuntimes
            published = $publishedRuntime
        }
        selfTest = [ordered]@{
            host = 'native-apphost'
            selfContained = $true
            runtimeFrameworkVersion = $runtimeFrameworkVersion
            passed = [int]$selfTest.passed
            failed = [int]$selfTest.failed
            skipped = [int]$selfTest.skipped
            elapsedMs = [long]$selfTest.elapsedMs
        }
        installerMaintenanceTests = [ordered]@{
            host = 'Windows-PowerShell-5.1-elevated'
            passed = [int]$installerTests.passed
            failed = [int]$installerTests.failed
            skipped = [int]$installerTests.skipped
            elapsedMs = [long]$installerTests.elapsedMs
            sourceSha256 = $installerTestSourceHash
            testScriptSha256 = $installerTestScriptHash
            resultsFile = [IO.Path]::GetFileName($installerTestPath)
            resultsSha256 = (Get-FileHash -LiteralPath $installerTestPath -Algorithm SHA256).Hash
            productionRootTouched = $false
            testOnlyCompilationSymbol = 'STEAMSENTINEL_INSTALLER_TESTS'
        }
        installerMachineStateTests = [ordered]@{
            host = 'Windows-PowerShell-5.1-elevated'
            passed = [int]$machineStateTests.passed
            failed = [int]$machineStateTests.failed
            skipped = [int]$machineStateTests.skipped
            elapsedMs = [long]$machineStateTests.elapsedMs
            sourceSha256 = $machineStateTestSourceHash
            testScriptSha256 = $machineStateTestScriptHash
            resultsFile = [IO.Path]::GetFileName($machineStateTestPath)
            resultsSha256 = (Get-FileHash -LiteralPath $machineStateTestPath -Algorithm SHA256).Hash
            productionRootTouched = $false
            productionRegistryTouched = $false
            testOnlyCompilationSymbol = 'STEAMSENTINEL_INSTALLER_TESTS'
        }
        signing = [ordered]@{
            status = $signatureStatus
            timestampUrl = if ($null -eq $signingProfile) { $null } else { $signingProfile.TimestampUrl }
            certificateThumbprint = if ($null -eq $signingProfile) { $null } else { $signingProfile.Thumbprint }
        }
        source = [ordered]@{
            method = 'git archive'
            includesIgnoredFiles = $false
            status = @($statusLines)
        }
        builtAtUtc = $builtAtUtc
    }
    [IO.File]::WriteAllText($metadataPath, ($metadata | ConvertTo-Json -Depth 10), [Text.UTF8Encoding]::new($false))

    $releaseHashes = Get-ChildItem -LiteralPath $stageRoot -File |
        Where-Object FullName -ne $checksumPath |
        Sort-Object Name |
        ForEach-Object { '{0} *{1}' -f (Get-FileHash -Algorithm SHA256 -LiteralPath $_.FullName).Hash, $_.Name }
    Write-Utf8Lines -Path $checksumPath -Lines $releaseHashes

    if (Test-Path -LiteralPath $workRoot) {
        Assert-ChildPath $workRoot $stageRoot
        Remove-Item -LiteralPath $workRoot -Recurse -Force
    }
    $signingCache = Join-Path $stageRoot 'signing-cache'
    if (Test-Path -LiteralPath $signingCache) {
        Assert-ChildPath $signingCache $stageRoot
        Remove-Item -LiteralPath $signingCache -Recurse -Force
    }

    # Directory.Move is an atomic same-volume rename and fails if the final
    # name appeared after the earlier check; Move-Item would instead nest the
    # staging directory inside an existing directory.
    [IO.Directory]::Move($stageRoot, $finalBundlePath)
    $completed = $true

    Write-Host "BUNDLE=$finalBundlePath"
    Write-Host "PACKAGE_DIR=$(Join-Path $finalBundlePath $packageName)"
    Write-Host "BINARY_ZIP=$(Join-Path $finalBundlePath ([IO.Path]::GetFileName($archivePath)))"
    Write-Host "SOURCE_ZIP=$(Join-Path $finalBundlePath ([IO.Path]::GetFileName($sourceArchivePath)))"
    if (-not $SkipInstaller) { Write-Host "SETUP=$(Join-Path $finalBundlePath ([IO.Path]::GetFileName($setupPath)))" }
    Write-Host "BUILD_ID=$buildId"
}
finally {
    if (-not $completed -and (Test-Path -LiteralPath $stageRoot)) {
        Assert-ChildPath $stageRoot $OutputRoot
        # Retain actual failed test results/source for diagnosis. A staging directory
        # is not a release bundle and is never promoted by a later build.
        Write-Warning "Incomplete build retained for diagnosis: $stageRoot"
    }
}
