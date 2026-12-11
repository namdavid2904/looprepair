# Lab smoke check for the LoopRepair Docker image.
# Usage (from the repo root):
#   powershell -ExecutionPolicy Bypass -File src/looprepair/lab/smoke_check.ps1
# Output: a timestamped log file in the runs/ folder.

$Image  = "fino2020/looprepair:v1.0"
$RunDir = "runs"
New-Item -ItemType Directory -Force -Path $RunDir | Out-Null
$Log = Join-Path $RunDir ("lab_smoke_" + (Get-Date -Format "yyyyMMdd_HHmmss") + ".txt")

function Run-Step {
    param([string]$Name, [scriptblock]$Command)
    "==== $Name ====" | Tee-Object -FilePath $Log -Append
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    & $Command 2>&1 | Tee-Object -FilePath $Log -Append
    $code = $LASTEXITCODE
    $sw.Stop()
    $secs = [math]::Round($sw.Elapsed.TotalSeconds, 1)
    "[exit code: $code | time: $secs s]" | Tee-Object -FilePath $Log -Append
    "" | Tee-Object -FilePath $Log -Append
}

Run-Step "Host OS" {
    Get-CimInstance Win32_OperatingSystem | Select-Object Caption, Version, OSArchitecture | Format-List
}
Run-Step "Docker version" { docker version }
Run-Step "Docker resources (CPUs, memory)" {
    docker info --format "CPUs: {{.NCPU}}  Memory (bytes): {{.MemTotal}}  OS: {{.OperatingSystem}}"
}
Run-Step "Pull image" { docker pull $Image }
Run-Step "Image details" {
    docker image inspect $Image --format "ID: {{.Id}}  Size (bytes): {{.Size}}  Arch: {{.Architecture}}"
}
Run-Step "Container starts and shows basic info" {
    docker run --rm --entrypoint sh $Image -c "uname -a; echo; ls /; echo; ls ~"
}

"Log saved to: $Log"