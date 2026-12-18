<#
    Offline tests for Collect-OptivEdgeConfiguration.ps1. No device, no network.

    Run on Windows PowerShell 5.1, which is what the script targets:

        powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tests\Invoke-CollectorTests.ps1

    The script is dot-sourced, which loads its functions without running either mode.
#>
[CmdletBinding()]
param([string] $ScriptPath)

$ErrorActionPreference = 'Stop'

if (-not $ScriptPath) {
    $ScriptPath = Join-Path (Split-Path -Parent $PSScriptRoot) 'Collect-OptivEdgeConfiguration.ps1'
}
. $ScriptPath

$script:Failures = 0
function Check {
    param([string] $Name, $Actual, $Expected)
    if ("$Actual" -eq "$Expected") { Write-Host ("  PASS  " + $Name) }
    else {
        Write-Host ("  FAIL  {0}: got '{1}' want '{2}'" -f $Name, $Actual, $Expected) -ForegroundColor Red
        $script:Failures++
    }
}

$work = Join-Path $env:TEMP ('oe-collector-tests-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $work -Force | Out-Null

try {
    Write-Host '-- the selection a person types --'
    Check 'single'         ((ConvertFrom-SelectionText -Text '3' -Count 8) -join ',') '3'
    Check 'list'           ((ConvertFrom-SelectionText -Text '1,3,5' -Count 8) -join ',') '1,3,5'
    Check 'range'          ((ConvertFrom-SelectionText -Text '2-5' -Count 8) -join ',') '2,3,4,5'
    Check 'mixed'          ((ConvertFrom-SelectionText -Text '1,4-6, 8' -Count 8) -join ',') '1,4,5,6,8'
    Check 'all'            ((ConvertFrom-SelectionText -Text 'all' -Count 3) -join ',') '1,2,3'
    Check 'dedupes'        ((ConvertFrom-SelectionText -Text '2,2,1-2' -Count 8) -join ',') '1,2'
    # Each of these must be REFUSED rather than guessed at: a mis-read range does not fail
    # loudly, it quietly collects the wrong devices.
    Check 'past the end'   ((ConvertFrom-SelectionText -Text '9' -Count 8) -join ',') ''
    Check 'zero'           ((ConvertFrom-SelectionText -Text '0' -Count 8) -join ',') ''
    Check 'backwards'      ((ConvertFrom-SelectionText -Text '5-2' -Count 8) -join ',') ''
    Check 'range past end' ((ConvertFrom-SelectionText -Text '1-99' -Count 8) -join ',') ''
    Check 'words'          ((ConvertFrom-SelectionText -Text 'first two' -Count 8) -join ',') ''
    Check 'partly junk'    ((ConvertFrom-SelectionText -Text '1,x' -Count 8) -join ',') ''

    Write-Host '-- scope file round trip --'
    $selections = @(
        [PSCustomObject]@{ HostName = 'panorama-a.example.com'; Devices = @(
            [PSCustomObject]@{ Serial = '013201001085'; Hostname = 'fw-core-tpa-a'; Model = 'PA-5220' },
            [PSCustomObject]@{ Serial = '013201001475'; Hostname = 'fw-core-tpa-b'; Model = 'PA-5220' }) },
        [PSCustomObject]@{ HostName = 'panorama-b.example.com'; Devices = @(
            [PSCustomObject]@{ Serial = '0009C101234'; Hostname = 'pan-fw-111'; Model = 'PA-VM' }) }
    )
    $scopePath = Join-Path $work 'scope.txt'
    Write-ScopeFile -Path $scopePath -StationSelections $selections
    $back = @(Read-ScopeFile -Path $scopePath)
    Check 'two stations'    $back.Count 2
    Check 'first station'   $back[0].HostName 'panorama-a.example.com'
    Check 'first serials'   ($back[0].Serials -join ',') '013201001085,013201001475'
    Check 'second serials'  ($back[1].Serials -join ',') '0009C101234'

    Write-Host '-- a scope file edited by hand --'
    $hand = Join-Path $work 'hand.txt'
    @('# a comment', '', '[fw.example.com]', '  0011AA22  ', '0033BB44   # note') | Set-Content $hand
    Check 'hand edited' ((@(Read-ScopeFile -Path $hand))[0].Serials -join ',') '0011AA22,0033BB44'

    $orphan = Join-Path $work 'orphan.txt'
    @('0011AA22') | Set-Content $orphan
    try { Read-ScopeFile -Path $orphan | Out-Null; Check 'serial with no station' 'accepted' 'refused' }
    catch { Check 'serial with no station' 'refused' 'refused' }

    Write-Host '-- station folder names --'
    Check 'sanitised'  (Get-StationFolderName -HostName '10.1.2.3:443') '10.1.2.3_443'
    Check 'unchanged'  (Get-StationFolderName -HostName 'pano-a.example.com') 'pano-a.example.com'

    Write-Host '-- PAN-OS answers a failed command with HTTP 200 --'
    $ok = Join-Path $work 'ok.xml'
    Set-Content $ok '<response status="success"><result/></response>' -Encoding UTF8
    Check 'success seen' (Test-PanSuccess -Path $ok) $true
    $err = Join-Path $work 'err.xml'
    Set-Content $err '<response status="error" code="13"><msg><line>not connected</line></msg></response>' -Encoding UTF8
    Check 'error seen'   (Test-PanSuccess -Path $err) $false

    Write-Host '-- state survives a restart --'
    $statePath = Join-Path $work 'state.json'
    $state = @{}
    $state['station|serial|show_config_merged'] = [PSCustomObject]@{
        Status = 'ok'; Path = 'x.xml'; Bytes = 10; CollectedAt = '2026-09-23T00:00:00Z' }
    Save-State -Path $statePath -State $state
    $loaded = Get-State -Path $statePath
    Check 'state reloads'  $loaded['station|serial|show_config_merged'].Status 'ok'
    Check 'bytes reload'   $loaded['station|serial|show_config_merged'].Bytes 10

    Write-Host '-- manifest --'
    Write-Manifest -Root $work -State $loaded -StartedAt (Get-Date) `
        -Stations @([PSCustomObject]@{ HostName = 'panorama-a.example.com'; Serials = @('013201001085') })
    $manifest = Get-Content (Join-Path $work 'manifest.json') -Raw | ConvertFrom-Json
    Check 'schema version' $manifest.schema_version 1
    Check 'station named'  $manifest.stations[0].hostname 'panorama-a.example.com'
    Check 'item recorded'  $manifest.items[0].status 'ok'

    Write-Host '-- archive, and the plain files stay --'
    $archive = New-BundleArchive -Root $work
    Check 'archive written' (Test-Path $archive) $true
    Check 'scope file kept' (Test-Path $scopePath) $true

    Write-Host '-- encryption --'
    # The committed test key. It opens the golden bundle in tests\fixtures and nothing else:
    # a deployment generates its own, and this one has never encrypted a real configuration.
    $keyFile = Join-Path $PSScriptRoot 'fixtures\test-collection-key.json'
    $key = Get-Content -LiteralPath $keyFile -Raw | ConvertFrom-Json
    $literal = '{0}|{1}|{2}' -f $key.key_id, $key.modulus_b64, $key.exponent_b64

    $parsed = ConvertFrom-PublicKeyLiteral -Literal $literal
    Check 'key id parsed'   $parsed.KeyId $key.key_id
    Check 'modulus parsed'  $parsed.Modulus $key.modulus_b64

    # A MALFORMED KEY MUST THROW, NOT SILENTLY PRODUCE A FILE NOBODY CAN OPEN.
    $threw = $false
    try { ConvertFrom-PublicKeyLiteral -Literal 'only|two' | Out-Null } catch { $threw = $true }
    Check 'malformed key refused' $threw $true

    $sealed = Protect-BundleArchive -ArchivePath $archive -KeyLiteral $literal
    Check 'sealed written'  (Test-Path $sealed) $true
    Check 'sealed extension' ([System.IO.Path]::GetExtension($sealed)) '.oeb'
    # THE PLAINTEXT ARCHIVE IS STILL THERE AT THIS LEVEL - Invoke-CollectMode removes it, not
    # this function, because a caller that encrypts to a second destination should not lose
    # its input.
    Check 'input untouched' (Test-Path $archive) $true

    $bytes = [System.IO.File]::ReadAllBytes($sealed)
    $firstLine = [System.Text.Encoding]::UTF8.GetString($bytes, 0, 18)
    Check 'magic line'      $firstLine 'OPTIVEDGE-BUNDLE-1'
    # It must be longer than its input: header, IV, padding and the tag all add to it, and an
    # output the same size as the input would mean nothing was encrypted at all.
    Check 'grew by overhead' ((Get-Item $sealed).Length -gt (Get-Item $archive).Length) $true

    $text = [System.Text.Encoding]::UTF8.GetString($bytes)
    $headerEnd = $text.IndexOf("`n", 19)
    $header = $text.Substring(19, $headerEnd - 19) | ConvertFrom-Json
    Check 'header key id'   $header.key_id $key.key_id
    Check 'header cipher'   $header.cipher 'AES-256-CBC'
    Check 'header mac'      $header.mac 'HMAC-SHA256'
    Check 'header wrap'     $header.key_wrap 'RSA-OAEP-SHA256'
    # The client name must NEVER be in the header: it is the one part an interceptor can read.
    Check 'no client name'  ($header.PSObject.Properties.Name -contains 'client_name') $false

    # AND THE PAYLOAD MUST NOT BE THE ARCHIVE. A zip starts PK; if those bytes survive anywhere
    # past the header then something was copied rather than encrypted.
    $afterHeader = $headerEnd + 1
    $pk = [System.Text.Encoding]::ASCII.GetString($bytes, $afterHeader + 16, 2)
    Check 'payload not plain' ($pk -ne 'PK') $true

    # SEALING THE SAME INPUT TWICE MUST REUSE NOTHING. A fixed IV in CBC tells anyone holding two
    # of a customer's archives how far their leading blocks agree, and a reused wrapped secret
    # would be worse. Measured here because nothing else in either suite notices.
    $again = Protect-BundleArchive -ArchivePath $archive -KeyLiteral $literal
    $secondBytes = [System.IO.File]::ReadAllBytes($again)
    $secondText = [System.Text.Encoding]::UTF8.GetString($secondBytes)
    $secondEnd = $secondText.IndexOf("`n", 19)
    $secondHeader = $secondText.Substring(19, $secondEnd - 19) | ConvertFrom-Json
    Check 'wrapped key fresh' ($secondHeader.wrapped_key -ne $header.wrapped_key) $true
    $ivOne = [Convert]::ToBase64String($bytes, $headerEnd + 1, 16)
    $ivTwo = [Convert]::ToBase64String($secondBytes, $secondEnd + 1, 16)
    Check 'iv fresh'           ($ivOne -ne $ivTwo) $true
    Remove-Item -LiteralPath $again -Force

    Write-Host ''
    if ($script:Failures -eq 0) { Write-Host 'ALL PASS' -ForegroundColor Green }
    else { Write-Host ("{0} FAILURE(S)" -f $script:Failures) -ForegroundColor Red; exit 1 }
}
finally {
    Remove-Item $work -Recurse -Force -ErrorAction SilentlyContinue
    Remove-Item ($work + '.zip') -Force -ErrorAction SilentlyContinue
    Remove-Item ($work + '.oeb') -Force -ErrorAction SilentlyContinue
}
