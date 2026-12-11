# Scan an image locally, then push it only if it passes.
# Usage: .\scan-push.ps1 us-docker.pkg.dev/PROJECT/REPO/app:1.2.3 [-AllTags]
param(
    [Parameter(Mandatory = $true)][string]$Image,
    [switch]$AllTags
)
$scanner = Join-Path $PSScriptRoot 'redredoak.py'
$scanArgs = @('scan', $Image)
if ($AllTags) { $scanArgs += '--all-tags' }

python $scanner @scanArgs
if ($LASTEXITCODE -ne 0) {
    Write-Host "Not pushing $Image (redredoak exit code $LASTEXITCODE)." -ForegroundColor Red
    exit $LASTEXITCODE
}
if ($AllTags) { docker push --all-tags $Image } else { docker push $Image }
exit $LASTEXITCODE
