#Requires -Version 5.1
<#
.SYNOPSIS
    PowerShell header checks for WebMisconfigurationScanner (mrdineshpathro).

.DESCRIPTION
    Runs the same security-header analysis as the Python core through pwsh on
    Kali Linux, giving a second, independent implementation that can be diffed
    against the Python result. AUTHORIZED TESTING ONLY.

    Input  : JSON on stdin, e.g. {"target":"https://example.com","timeout":10}
             (falls back to a URL argument: pwsh -File checks.ps1 https://x)
    Output : a single JSON object on stdout
    Exit   : 0 always when JSON was produced (fail-soft by design)

.EXAMPLE
    echo '{"target":"https://example.com"}' | pwsh -NoProfile -File modules/ps/checks.ps1
#>

[CmdletBinding()]
param(
    [Parameter(Position = 0)][string]$Url
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'   # keeps stderr clean under pwsh

function Write-JsonResult {
    param($Object)
    $Object | ConvertTo-Json -Depth 8 -Compress
}

function Get-Context {
    param([string]$FallbackUrl)
    $ctx = @{ target = ''; timeout = 10 }
    try {
        if (-not [Console]::IsInputRedirected) {
            $ctx.target = $FallbackUrl
            return $ctx
        }
        $raw = [Console]::In.ReadToEnd()
        if ([string]::IsNullOrWhiteSpace($raw)) {
            $ctx.target = $FallbackUrl
            return $ctx
        }
        $parsed = $raw | ConvertFrom-Json
        if ($parsed.target) { $ctx.target = [string]$parsed.target }
        if ($parsed.timeout) {
            $t = [double]$parsed.timeout
            if ($t -ge 1 -and $t -le 120) { $ctx.timeout = $t }
        }
    }
    catch {
        # Regex fallback if the payload is not strict JSON.
        if ($raw -match '"target"\s*:\s*"([^"]+)"') { $ctx.target = $Matches[1] }
    }
    return $ctx
}

function Invoke-HeaderProbe {
    param([string]$TargetUrl, [int]$TimeoutSec = 10)
    $result = @{
        ok         = $false
        status     = 0
        headers    = @{}
        error      = $null
        final_url  = $TargetUrl
        redirects  = 0
    }
    try {
        # Windows PowerShell needs TLS 1.2 explicitly; harmless on pwsh 7.
        try { [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 } catch { }

        $request = [System.Net.HttpWebRequest]::Create($TargetUrl)
        $request.Method         = 'GET'
        $request.Timeout        = $TimeoutSec * 1000
        $request.ReadWriteTimeout = $TimeoutSec * 1000
        $request.AllowAutoRedirect = $true
        $request.MaximumAutomaticRedirections = 5
        $request.UserAgent      = 'WebMisconfigScanner/1.0 (powershell, authorized testing)'
        $request.Accept         = '*/*'

        # Certificate problems are reported by the TLS module; do not fail here.
        try {
            [System.Net.ServicePointManager]::ServerCertificateValidationCallback = { $true }
        } catch { }

        $response = $request.GetResponse()
        $result.status   = [int]$response.StatusCode
        $result.ok       = $true
        $result.final_url = $response.ResponseUri.AbsoluteUri
        foreach ($name in $response.Headers.AllKeys) {
            $result.headers[$name.ToLower()] = $response.Headers[$name]
        }
        $response.Close()
    }
    catch [System.Net.WebException] {
        $webResp = $_.Exception.Response
        if ($webResp) {
            $result.status = [int]$webResp.StatusCode
            $result.ok = $true
            foreach ($name in $webResp.Headers.AllKeys) {
                $result.headers[$name.ToLower()] = $webResp.Headers[$name]
            }
        } else {
            $result.error = $_.Exception.Message
        }
    }
    catch {
        $result.error = "$($_.Exception.GetType().Name): $($_.Exception.Message)"
    }
    return $result
}

# ---------------------------------------------------------------------------
# Header rules (ids match wmscore/checks.py so duplicates collapse on merge)
# ---------------------------------------------------------------------------
function Test-SecurityHeaders {
    param($Probe, [string]$TargetUrl)

    $rules = @(
        @{ Header = 'content-security-policy'; Id = 'HDR-CSP';         Severity = 'medium'; Title = 'Missing Content-Security-Policy header' }
        @{ Header = 'strict-transport-security'; Id = 'HDR-HSTS';      Severity = 'medium'; Title = 'Missing Strict-Transport-Security header' }
        @{ Header = 'x-frame-options';        Id = 'HDR-XFO';          Severity = 'low';    Title = 'Missing X-Frame-Options header' }
        @{ Header = 'x-content-type-options'; Id = 'HDR-XCTO';         Severity = 'low';    Title = 'Missing X-Content-Type-Options header' }
        @{ Header = 'referrer-policy';        Id = 'HDR-REFERRER';     Severity = 'low';    Title = 'Missing Referrer-Policy header' }
        @{ Header = 'permissions-policy';     Id = 'HDR-PERMISSIONS';  Severity = 'info';   Title = 'Missing Permissions-Policy header' }
    )

    $findings = @()
    $isHttps = $TargetUrl -match '^https://'
    foreach ($rule in $rules) {
        if ($rule.Header -eq 'strict-transport-security' -and -not $isHttps) { continue }
        $value = $Probe.headers[$rule.Header]
        if (-not [string]::IsNullOrWhiteSpace($value)) { continue }
        if ($rule.Header -eq 'x-frame-options') {
            $csp = [string]$Probe.headers['content-security-policy']
            if ($csp -match 'frame-ancestors') { continue }
        }
        $findings += [pscustomobject]@{
            id          = $rule.Id
            title       = "$($rule.Title) [pwsh confirmation]"
            severity    = $rule.Severity
            category    = 'headers'
            url         = $Probe.final_url
            evidence    = "Response $($Probe.status) has no '$($rule.Header)' header (PowerShell client)."
            remediation = 'Send the header on every response; see OWASP Secure Headers Project.'
            reference   = 'https://owasp.org/www-project-secure-headers/'
            cwe         = 'CWE-693'
            cvss        = 4.3
            module      = 'ps'
        }
    }

    # Cookie flags (Set-Cookie is a multi-value header)
    $setCookie = $Probe.headers['set-cookie']
    if ($setCookie) {
        $cookies = @($setCookie) -split ',(?=[^;]+=)'   # one entry per cookie
        foreach ($cookie in $cookies) {
            $name = ($cookie -split '=')[0].Trim()
            $attrs = $cookie.ToLower()
            if ($isHttps -and $attrs -notmatch ';\s*secure') {
                $findings += [pscustomobject]@{
                    id = 'COOKIE-NO-SECURE'; title = "Cookie '$name' set without Secure [pwsh]"
                    severity = 'high'; category = 'cookies'; url = $Probe.final_url
                    evidence = "Set-Cookie: $($cookie.Substring(0, [Math]::Min(180, $cookie.Length)))"
                    remediation = 'Add the Secure attribute.'; reference = 'https://owasp.org/www-answer/owasp-top-10-2021/'
                    cwe = 'CWE-614'; cvss = 6.1; module = 'ps'
                }
            }
            if ($attrs -notmatch ';\s*httponly') {
                $findings += [pscustomobject]@{
                    id = 'COOKIE-NO-HTTPONLY'; title = "Cookie '$name' readable by JavaScript [pwsh]"
                    severity = 'medium'; category = 'cookies'; url = $Probe.final_url
                    evidence = "Set-Cookie: $($cookie.Substring(0, [Math]::Min(180, $cookie.Length)))"
                    remediation = 'Add HttpOnly.'; reference = 'https://owasp.org/www-answer/owasp-top-10-2021/'
                    cwe = 'CWE-1004'; cvss = 4.3; module = 'ps'
                }
            }
            if ($attrs -notmatch ';\s*samesite') {
                $findings += [pscustomobject]@{
                    id = 'COOKIE-NO-SAMESITE'; title = "Cookie '$name' has no SameSite attribute [pwsh]"
                    severity = 'medium'; category = 'cookies'; url = $Probe.final_url
                    evidence = "Set-Cookie: $($cookie.Substring(0, [Math]::Min(180, $cookie.Length)))"
                    remediation = 'Add SameSite=Lax or Strict.'; reference = 'https://owasp.org/www-answer/owasp-top-10-2021/'
                    cwe = 'CWE-1275'; cvss = 4.3; module = 'ps'
                }
            }
        }
    }

    # Technology disclosure
    foreach ($h in @('server', 'x-powered-by')) {
        $v = [string]$Probe.headers[$h]
        if ($v -match '(?i)(apache|nginx|iis|php|express|openssl|tomcat|gunicorn|werkzeug)[/\s]?\d' ) {
            $findings += [pscustomobject]@{
                id = "BANNER-$($h.ToUpper())"; title = "Verbose $h header reveals version [pwsh]"
                severity = 'low'; category = 'banner'; url = $Probe.final_url
                evidence = "$h`: $v"
                remediation = 'Suppress version details (ServerTokens Prod, server_tokens off).'
                reference = 'https://owasp.org/www-project-top-ten/'
                cwe = 'CWE-200'; cvss = 5.3; module = 'ps'
            }
        }
    }
    return $findings
}

# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
try {
    $ctx = Get-Context -FallbackUrl $Url
    if ([string]::IsNullOrWhiteSpace($ctx.target)) {
        Write-JsonResult @{ module = 'ps'; ok = $false; error = 'no target supplied' }
        exit 2
    }
    if ($ctx.target -notmatch '^https?://') {
        Write-JsonResult @{ module = 'ps'; ok = $false; target = $ctx.target; error = 'target must start with http:// or https://' }
        exit 2
    }

    $probe = Invoke-HeaderProbe -TargetUrl $ctx.target -TimeoutSec ([int]$ctx.timeout)
    if (-not $probe.ok) {
        Write-JsonResult @{
            module = 'ps'; ok = $false; target = $ctx.target
            error  = if ($probe.error) { $probe.error } else { 'request failed' }
        }
        exit 0
    }

    $findings = @(Test-SecurityHeaders -Probe $probe -TargetUrl $ctx.target)
    Write-JsonResult @{
        module   = 'ps'
        ok       = $true
        target   = $ctx.target
        data     = @{
            pwsh_version     = $PSVersionTable.PSVersion.ToString()
            status           = $probe.status
            final_url        = $probe.final_url
            header_count     = $probe.headers.Count
            server           = [string]$probe.headers['server']
        }
        findings = $findings
    }
    exit 0
}
catch {
    Write-JsonResult @{ module = 'ps'; ok = $false; error = "$($_.Exception.GetType().Name): $($_.Exception.Message)" }
    exit 0
}
