# install-loldrivers.ps1
# Installs the two data files of the DRIVERS tab: the LOLDrivers catalog and
# Microsoft's recommended driver block rules.
#
# Sources:
#   - https://www.loldrivers.io/api/drivers.json
#     the published LOLDrivers catalog (magicsword-io/LOLDrivers, Apache-2.0):
#     every known-vulnerable or malicious driver with the hashes of its samples
#   - https://aka.ms/VulnerableDriverBlockList
#     Microsoft's recommended driver block rules, a ZIP of the Code Integrity
#     policy. Published by Microsoft, fetched from the official download.
#
# Together they answer the question of the tab: is this .sys a known-vulnerable
# driver (the catalog), and is it blocked on this machine (the policy's deny
# rules)? Without them the tab still works - every driver reads `unknown`.
#
# Expected paths after install (webui/app.py owns them, this script follows):
#   C:\tools\loldrivers\loldrivers.json   read by webui/driver_catalog.py
#   C:\tools\loldrivers\policy.xml        read by webui/driver_policy.py
#   C:\tools\loldrivers\policy.p7b        the binary Code Integrity policy of the
#                                         same package. It has no parser in TDC
#                                         and is placed unread, for whoever
#                                         brings one; policy.xml is what is read.
#   C:\tools\loldrivers\tdc-release.txt   the marker: stand and source per file
#
# A copy the host brought is preferred: `make loldrivers` on the host writes
# prebuilt/loldrivers. Which path carries that folder into the VM differs, and
# only two of them do: Vagrant's file provisioner (both Vagrantfiles, behind
# `if Dir.exist?("prebuilt")`) and `scripts/deploy-utm.py --install
# install-loldrivers.ps1`, which pushes prebuilt/ before it runs this script.
# The guided UTM setup (scripts/setup-macos-utm.sh) packages config, webui,
# rules and scripts and not prebuilt, so on that path there is no host copy and
# this script downloads both itself - the fake-internet isolation of the
# chamber is per detonation session, not for provisioning.
#
# Nothing here is required. A file that did not arrive is a named state, not a
# failure: the script ends in 0 and says what the tab will show. Only -Force -
# a replacement somebody asked for - ends in 1 when it did not happen.
#
# Run as Administrator
#
# Parameters:
#   -Force   fetch again even if both files are already installed

param(
    [switch]$Force
)

$ErrorActionPreference = "Continue"
Set-StrictMode -Version Latest
# The progress bar slows Invoke-WebRequest down badly, and the catalog is tens of MB.
$ProgressPreference = "SilentlyContinue"

Write-Host "=== Installing the LOLDrivers catalog and the driver blocklist ===" -ForegroundColor Cyan

[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$InstallDir   = "C:\tools\loldrivers"
$CatalogFile  = "$InstallDir\loldrivers.json"
$PolicyFile   = "$InstallDir\policy.xml"
$P7bFile      = "$InstallDir\policy.p7b"
$Prebuilt     = "C:\vagrant\prebuilt\loldrivers"
$CatalogUrl   = "https://www.loldrivers.io/api/drivers.json"
$BlocklistUrl = "https://aka.ms/VulnerableDriverBlockList"
$Staging      = Join-Path ([IO.Path]::GetTempPath()) "tdc-loldrivers"
$Timeout      = 300

# OS architecture from the registry (children of emulated x64 processes see AMD64).
# Neither file depends on it - they are data, read by Python on both - but the
# marker names the box its copies sit on.
$osArch = $null
try {
    $osArch = (Get-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Environment" -Name PROCESSOR_ARCHITECTURE -ErrorAction Stop).PROCESSOR_ARCHITECTURE
} catch { $osArch = $null }
if (-not $osArch) { $osArch = $env:PROCESSOR_ARCHITEW6432 }
if (-not $osArch) { $osArch = $env:PROCESSOR_ARCHITECTURE }
$isArm64 = ($osArch -eq "ARM64")
$arch = if ($isArm64) { "arm64" } else { "x64" }

if ((Test-Path $CatalogFile) -and (Test-Path $PolicyFile) -and -not $Force) {
    Write-Host "[+] Catalog and blocklist already installed in $InstallDir" -ForegroundColor Green
    if (Test-Path "$InstallDir\tdc-release.txt") {
        # Nothing refreshes these files on its own, so say how old the copies are.
        Get-Content "$InstallDir\tdc-release.txt" | ForEach-Object { Write-Host "    $_" -ForegroundColor Gray }
    }
    Write-Host "    Re-run with -Force to fetch them again." -ForegroundColor Gray
    exit 0
}

# --- What a file has to be before it is installed ---------------------------
# A file that reaches C:\tools\loldrivers and then reads as `unreadable` is worse
# than the `missing` of a box without it: the tab would report a broken artifact
# where it could report an honest gap. So each download is staged, checked, and
# only then copied in - which also means a failed refresh leaves the copy that
# is there untouched.

function Test-CatalogFile {
    param([Parameter(Mandatory = $true)][string]$Path)
    # Cheap on purpose: the published catalog is tens of MB of JSON, and parsing it
    # here would cost a minute of provisioning. This answers "a complete array of
    # entries"; the reading is webui/driver_catalog.py's, and a file it cannot read
    # is reported by /api/drivers/catalog as `unreadable` with the reason.
    $file = Get-Item -LiteralPath $Path -ErrorAction SilentlyContinue
    if (-not $file -or $file.Length -lt 1024) {
        $size = if ($file) { $file.Length } else { 0 }
        Write-Host "[!] $Path is $size bytes: that is an error page or an empty answer, not the catalog" -ForegroundColor Yellow
        return $false
    }
    $head = ""
    $tail = ""
    try {
        $stream = [IO.File]::OpenRead($Path)
        try {
            $buffer = New-Object byte[] 65536
            $read = $stream.Read($buffer, 0, $buffer.Length)
            $head = [Text.Encoding]::UTF8.GetString($buffer, 0, $read)
            [void]$stream.Seek(-64, [IO.SeekOrigin]::End)
            $read = $stream.Read($buffer, 0, 64)
            $tail = [Text.Encoding]::UTF8.GetString($buffer, 0, $read)
        } finally {
            $stream.Dispose()
        }
    } catch {
        Write-Host "[!] $Path could not be read: $_" -ForegroundColor Yellow
        return $false
    }
    if ($head -notmatch '^[\s\uFEFF]*\[') {
        Write-Host "[!] $Path does not begin a list of entries: the feed answered with something else" -ForegroundColor Yellow
        return $false
    }
    if ($tail -notmatch '\][\s\uFEFF]*$') {
        Write-Host "[!] $Path does not end: the transfer was cut short" -ForegroundColor Yellow
        return $false
    }
    if ($head -notmatch '"Id"') {
        # driver_catalog needs an Id per entry to address it by; a list without one
        # is a list of nothing it could look up
        Write-Host "[!] $Path carries no entry with an Id" -ForegroundColor Yellow
        return $false
    }
    Write-Host "    ${Path}: $($file.Length) bytes, a complete list of entries" -ForegroundColor Gray
    return $true
}

function Test-PolicyFile {
    param([Parameter(Mandatory = $true)][string]$Path)
    # The policy XML is half a megabyte, so this is the real check: well-formed, an
    # <SiPolicy> root (what webui/driver_policy.py requires) and at least one
    # <Deny>. An empty policy is not a clean machine - installed, it would turn
    # every verdict into `unknown` while the file looks perfectly fine.
    $file = Get-Item -LiteralPath $Path -ErrorAction SilentlyContinue
    if (-not $file -or $file.Length -eq 0) {
        Write-Host "[!] $Path is empty or absent: no policy" -ForegroundColor Yellow
        return $false
    }
    try {
        $document = New-Object System.Xml.XmlDocument
        # loaded from the file, not from a string: the published XML carries a byte
        # order mark, and the loader reads the declared encoding
        $document.Load($Path)
    } catch {
        Write-Host "[!] $Path is not readable XML: $_" -ForegroundColor Yellow
        return $false
    }
    if (-not $document.DocumentElement -or $document.DocumentElement.LocalName -ne "SiPolicy") {
        $root = if ($document.DocumentElement) { $document.DocumentElement.LocalName } else { "nothing" }
        Write-Host "[!] $Path has <$root> as its root element, not <SiPolicy>" -ForegroundColor Yellow
        return $false
    }
    $deny = $document.GetElementsByTagName("Deny").Count
    if ($deny -eq 0) {
        Write-Host "[!] $Path denies nothing: it carries no <Deny> rule" -ForegroundColor Yellow
        return $false
    }
    Write-Host "    ${Path}: $($file.Length) bytes, $deny deny rules" -ForegroundColor Gray
    return $true
}

New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
Remove-Item $Staging -Recurse -Force -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Path $Staging -Force | Out-Null

# --- The catalog ------------------------------------------------------------
# One source after another: the copy the host brought, then the download. A file
# that does not check out makes its source no source - a corrupt or half-copied
# host file must not cost the box the catalog the feed would still have given it.
$catalogSource = $null
$catalogOk = $false
$catalogInstalled = $false
$catalogStaged = "$Staging\loldrivers.json"
if (Test-Path "$Prebuilt\loldrivers.json") {
    Write-Host "[*] Using the catalog the host brought: $Prebuilt\loldrivers.json" -ForegroundColor Yellow
    try {
        Copy-Item -LiteralPath "$Prebuilt\loldrivers.json" -Destination $catalogStaged -Force -ErrorAction Stop
        $catalogSource = "$Prebuilt\loldrivers.json"
    } catch {
        Write-Host "[!] The host copy could not be read: $_" -ForegroundColor Yellow
    }
    if ($catalogSource) { $catalogOk = Test-CatalogFile -Path $catalogStaged }
    if (-not $catalogOk) {
        Write-Host "[!] The copy the host brought is no catalog; trying the feed instead" -ForegroundColor Yellow
        $catalogSource = $null
    }
}
if (-not $catalogSource) {
    Write-Host "[*] Downloading the catalog: $CatalogUrl" -ForegroundColor Yellow
    try {
        Invoke-WebRequest -Uri $CatalogUrl -OutFile $catalogStaged -UseBasicParsing -TimeoutSec $Timeout
        $catalogSource = $CatalogUrl
    } catch {
        Write-Host "[!] Catalog download failed: $_" -ForegroundColor Yellow
    }
    if ($catalogSource) { $catalogOk = Test-CatalogFile -Path $catalogStaged }
}
if ($catalogOk) {
    try {
        # -ErrorAction Stop: a catalog that did not land is not installed, and the
        # marker must not claim it is
        Copy-Item -LiteralPath $catalogStaged -Destination $CatalogFile -Force -ErrorAction Stop
        $catalogInstalled = $true
        Write-Host "[+] Catalog installed: $CatalogFile" -ForegroundColor Green
    } catch {
        Write-Host "[!] $CatalogFile could not be written: $_" -ForegroundColor Red
    }
}

# --- The blocklist ----------------------------------------------------------
$policySource = $null
$policyOk = $false
$policyInstalled = $false
$policyStaged = "$Staging\policy.xml"
$p7bStaged = "$Staging\policy.p7b"
if (Test-Path "$Prebuilt\policy.xml") {
    Write-Host "[*] Using the blocklist the host brought: $Prebuilt\policy.xml" -ForegroundColor Yellow
    try {
        Copy-Item -LiteralPath "$Prebuilt\policy.xml" -Destination $policyStaged -Force -ErrorAction Stop
        $policySource = "$Prebuilt\policy.xml"
    } catch {
        Write-Host "[!] The host copy could not be read: $_" -ForegroundColor Yellow
    }
    if ($policySource) { $policyOk = Test-PolicyFile -Path $policyStaged }
    if ($policyOk -and (Test-Path "$Prebuilt\policy.p7b")) {
        # Its own try: the .p7b is nothing anybody reads, so it may not cost us the XML.
        try {
            Copy-Item -LiteralPath "$Prebuilt\policy.p7b" -Destination $p7bStaged -Force -ErrorAction Stop
        } catch {
            Write-Host "[!] The host copy of policy.p7b could not be read: $_" -ForegroundColor Yellow
        }
    }
    if (-not $policyOk) {
        Write-Host "[!] The copy the host brought is no policy; trying the download instead" -ForegroundColor Yellow
        $policySource = $null
    }
}
if (-not $policySource) {
    Write-Host "[*] Downloading the blocklist: $BlocklistUrl" -ForegroundColor Yellow
    $zipPath = "$Staging\VulnerableDriverBlockList.zip"
    $packageDir = "$Staging\package"
    try {
        Invoke-WebRequest -Uri $BlocklistUrl -OutFile $zipPath -UseBasicParsing -TimeoutSec $Timeout
        Expand-Archive -Path $zipPath -DestinationPath $packageDir -Force
        # The package carries the policy twice - in the format of today's Windows and
        # in the legacy one for pre-1903 - plus the binary blob as .p7b and once more
        # as .cip. Picked by suffix and not by name: the member names have changed
        # before. The sort puts the current format first.
        $xml = Get-ChildItem -Path $packageDir -Recurse -Filter "*.xml" -ErrorAction SilentlyContinue |
            Sort-Object { $_.Name -like "*LegacyFormat*" }, Name | Select-Object -First 1
        $blob = Get-ChildItem -Path $packageDir -Recurse -Filter "*.p7b" -ErrorAction SilentlyContinue |
            Sort-Object Name | Select-Object -First 1
        if ($xml) {
            Copy-Item -LiteralPath $xml.FullName -Destination $policyStaged -Force -ErrorAction Stop
            $policySource = "$BlocklistUrl ($($xml.Name))"
            if ($blob) {
                Copy-Item -LiteralPath $blob.FullName -Destination $p7bStaged -Force -ErrorAction Stop
            }
        } else {
            $carried = (Get-ChildItem -Path $packageDir -Recurse -ErrorAction SilentlyContinue |
                Select-Object -First 6 -ExpandProperty Name) -join ", "
            Write-Host "[!] The package carries no policy XML: $carried" -ForegroundColor Yellow
        }
    } catch {
        Write-Host "[!] Blocklist download failed: $_" -ForegroundColor Yellow
    }
    if ($policySource) { $policyOk = Test-PolicyFile -Path $policyStaged }
}
if ($policyOk) {
    try {
        Copy-Item -LiteralPath $policyStaged -Destination $PolicyFile -Force -ErrorAction Stop
        $policyInstalled = $true
        Write-Host "[+] Blocklist installed: $PolicyFile" -ForegroundColor Green
    } catch {
        Write-Host "[!] $PolicyFile could not be written: $_" -ForegroundColor Red
    }
    # The .p7b only rides along with a policy that checked out: it is the same
    # artifact in the package's own format, and nothing here can check it on its own.
    if ($policyInstalled -and (Test-Path $p7bStaged)) {
        try {
            Copy-Item -LiteralPath $p7bStaged -Destination $P7bFile -Force -ErrorAction Stop
            Write-Host "[+] Binary policy placed (unread): $P7bFile" -ForegroundColor Green
        } catch {
            Write-Host "[!] $P7bFile could not be written: $_" -ForegroundColor Yellow
        }
    } elseif ($policyInstalled -and (Test-Path $P7bFile)) {
        # The blocklist's two files come from one package: a .p7b of an older one
        # must not stay beside a newer policy.xml under a name that says otherwise.
        Remove-Item $P7bFile -Force -ErrorAction SilentlyContinue
        Write-Host "[*] No .p7b came with this policy; the older one was removed" -ForegroundColor Gray
    }
}

# --- The marker: stand and source of each file ------------------------------
# Not a release tag like the other tools': these are published data files, and
# what a reader needs is how old each one is and where it came from - a
# six-month-old catalog has to be tellable from today's. The stand is the file's
# own date (Copy-Item keeps it, so a catalog the host fetched in June stays a
# June catalog), not the day of this run.

function Get-ArtifactLine {
    param([string]$Label, [string]$Path, [string]$Source)
    $file = Get-Item -LiteralPath $Path -ErrorAction SilentlyContinue
    if (-not $file) { return "$Label absent" }
    if (-not $Source) { $Source = "unchanged by this run" }
    $digest = (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLower()
    return ("{0} stand:{1} bytes:{2} sha256:{3} source:{4}" -f $Label,
        $file.LastWriteTime.ToString("yyyy-MM-dd"), $file.Length, $digest, $Source)
}

$markerLines = @(
    "loldrivers-data installed:$(Get-Date -Format 'yyyy-MM-dd') arch:$arch",
    (Get-ArtifactLine -Label "catalog" -Path $CatalogFile -Source $catalogSource),
    (Get-ArtifactLine -Label "policy" -Path $PolicyFile -Source $policySource),
    (Get-ArtifactLine -Label "policy-p7b" -Path $P7bFile -Source $policySource),
    "note: policy-p7b is the binary Code Integrity policy and has no parser in TDC; the web UI reads policy.xml"
)
Set-Content -Path "$InstallDir\tdc-release.txt" -Value $markerLines -Encoding ASCII

Remove-Item $Staging -Recurse -Force -ErrorAction SilentlyContinue

# --- Summary ----------------------------------------------------------------
Write-Host ""
Write-Host "=== LOLDrivers data summary ===" -ForegroundColor Cyan
foreach ($line in $markerLines) { Write-Host "    $line" -ForegroundColor Gray }
if (-not $catalogInstalled) {
    Write-Host "[!] No catalog: every driver of the DRIVERS tab reads 'unknown'" -ForegroundColor Yellow
    Write-Host "    That is a named state, not a breakage. Fetch it on the host with 'make loldrivers'" -ForegroundColor Gray
    Write-Host "    and provision again, or re-run this script when the box can reach the net." -ForegroundColor Gray
}
if (-not $policyInstalled) {
    Write-Host "[!] No blocklist: every blocklist verdict reads 'unknown'" -ForegroundColor Yellow
    Write-Host "    Same two ways out as for the catalog." -ForegroundColor Gray
}
if ($catalogInstalled -and $policyInstalled) {
    Write-Host "[+] Both files are in place; /api/drivers/catalog reports them as 'ok'" -ForegroundColor Green
}

if ($Force -and -not ($catalogInstalled -and $policyInstalled)) {
    Write-Host "[!] Not everything was replaced - the files that are there (if any) are unchanged" -ForegroundColor Red
    exit 1
}

exit 0
