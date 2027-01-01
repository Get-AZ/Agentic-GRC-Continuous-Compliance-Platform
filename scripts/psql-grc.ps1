[CmdletBinding()]
param(
    [Parameter(ValueFromPipeline = $true)]
    [string[]]$PipedSql,

    [Parameter(ValueFromRemainingArguments = $true)]
    [string[]]$PsqlArgs
)

begin {
    $cid = docker ps --filter "publish=5433" --format "{{.ID}}" | Select-Object -First 1
    if (-not $cid) {
        throw "No running Docker container found publishing port 5433."
    }

    $argsToRun = @("exec", "-i", "-e", "PGPASSWORD=password", $cid, "psql", "-U", "postgres", "-d", "grc")
    if (-not $PsqlArgs -or $PsqlArgs.Count -eq 0) {
        $argsToRun += @("-v", "ON_ERROR_STOP=1")
    } else {
        $argsToRun += $PsqlArgs
    }

    $sqlBuffer = New-Object System.Collections.Generic.List[string]
    $hasPipedInput = $false
}

process {
    if ($null -ne $PipedSql) {
        $hasPipedInput = $true
        foreach ($chunk in $PipedSql) {
            $sqlBuffer.Add($chunk)
        }
    }
}

end {
    if ($hasPipedInput) {
        ($sqlBuffer -join "`n") | docker @argsToRun
    } else {
        docker @argsToRun
    }
}
