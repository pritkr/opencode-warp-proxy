#requires -Version 5.1
# Parse-check every fleet script without executing it.
# Usage (from the repository root): pwsh tests/parse-powershell.ps1
param([string]$Path = (Join-Path $PSScriptRoot '..\windows'))

$bad = 0
foreach ($file in Get-ChildItem -Path $Path -Recurse -Filter *.ps1 -ErrorAction SilentlyContinue) {
    $tokens = $null
    $errors = $null
    [void][System.Management.Automation.Language.Parser]::ParseFile($file.FullName, [ref]$tokens, [ref]$errors)
    if ($errors -and $errors.Count -gt 0) {
        $bad++
        Write-Output ("FAIL " + $file.FullName)
        foreach ($e in $errors) { Write-Output ("  " + $e.Extent.StartLineNumber + ": " + $e.Message) }
    } else {
        Write-Output ("OK   " + $file.Name)
    }
}
exit $bad