param(
    [ValidateSet('Debug','Release')][string]$Configuration='Debug',
    [ValidateSet('Solution','Native','CaptureSample')][string]$Target='Solution',
    [string]$PackageRoot,
    [switch]$Rebuild
)
$ErrorActionPreference='Stop'
$locator=Join-Path ([Environment]::GetFolderPath('ProgramFilesX86')) 'Microsoft Visual Studio\Installer\vswhere.exe'
if (!(Test-Path -LiteralPath $locator)) { throw 'Install Visual Studio 2022 or Build Tools 2022.' }
$install=& $locator -latest -version '[17.0,18.0)' -products '*' -requires Microsoft.Component.MSBuild Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
if (!$install) { throw 'Visual Studio 2022 MSBuild and x64 C++ tools are required. See VS2022\.vsconfig.' }
$msbuild=Join-Path $install 'MSBuild\Current\Bin\amd64\MSBuild.exe'
$action=if ($Rebuild) { 'Rebuild' } else { 'Build' }
$suffix=if ($Rebuild) { ':Rebuild' } else { '' }
$options=@('-nologo','-m','-verbosity:minimal','-property:Platform=x64',"-property:Configuration=$Configuration")
if ($PackageRoot) { $options+="-property:TgPackageRoot=$($ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($PackageRoot))" }
switch ($Target) {
    'Solution' { $options+=@('-restore',"-target:$action") }
    'Native' { $options+="-target:tgcore$suffix;tgusage$suffix" }
    'CaptureSample' { $options+="-target:CustomWindow$suffix" }
}
& $msbuild (Join-Path $PSScriptRoot 'TG-Guard.sln') @options
if ($LASTEXITCODE) { throw "MSBuild $Target $action failed ($LASTEXITCODE)." }
