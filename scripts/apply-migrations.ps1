param([switch]$BackfillExisting)
$ErrorActionPreference = "Stop"
$env:BACKFILL_EXISTING = if ($BackfillExisting) { "1" } else { "0" }
$runnerPath = Join-Path $PSScriptRoot "_apply_migrations.py"
python $runnerPath
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
