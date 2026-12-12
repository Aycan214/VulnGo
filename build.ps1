# Builds vulngo.exe with the version stamped in.
#   .\build.ps1            -> version "dev"
#   .\build.ps1 v0.1.0     -> vulngo v0.1.0
param([string]$Version = "dev")
$ErrorActionPreference = "Stop"
$ldflags = "-s -w -X github.com/Aycan214/vulngo/internal/version.Version=$Version"
go build -trimpath -ldflags $ldflags -o vulngo.exe .
& .\vulngo.exe --version
