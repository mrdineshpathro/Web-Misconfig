#!/usr/bin/env ruby
# frozen_string_literal: true
# ============================================================================
#  cors_check.rb - CORS misconfiguration checker
#  Part of WebMisconfigurationScanner by mrdineshpathro. AUTHORIZED TESTING ONLY.
#
#  Safe technique: sends an OPTIONS preflight and a plain GET carrying an
#  Origin header from a domain that does not belong to the target, then inspects
#  only the CORS response headers. No data is read, nothing is modified.
#
#  Reported issues:
#    * Access-Control-Allow-Origin: *                     (wildcard)
#    * ACAO reflects an arbitrary attacker origin         (reflected origin)
#        - ... together with Access-Control-Allow-Credentials: true -> critical
#        - ... with null origin -> allowed from sandboxed iframes / file://
#    * Access-Control-Allow-Origin includes our origin in a *list* (misuse)
#    * Access-Control-Allow-Credentials: true with wildcard (invalid + risky)
#    * Preflight allows dangerous methods (PUT/DELETE/PATCH) or any header
#    * Missing Vary: Origin while reflecting the origin (cache poisoning)
#
#  Input : {"target":"https://example.com"} on stdin
#  Output: one JSON object on stdout
#
#  Run: ruby modules/cors/cors_check.rb <<< '{"target":"https://example.com"}'
#  Dependencies: Ruby standard library only (net/http, uri, json).
# ============================================================================

require 'net/http'
require 'uri'
require 'json'
require 'openssl'

ATTACKER_ORIGINS = [
  'https://evil-attacker.example',
  'null'
].freeze

def read_context
  # A pipe reports stat.size == 0, so never trust the size: always try to read
  # (the caller closes stdin after writing). $stdin.read returns '' at EOF and
  # never blocks on a closed pipe.
  raw = begin
    $stdin.tty? ? '' : $stdin.read.to_s
  rescue StandardError
    ''
  end
  raw = ARGV[0].to_s if raw.strip.empty? && ARGV[0]
  ctx = {}
  begin
    ctx = JSON.parse(raw) unless raw.strip.empty?
  rescue JSON::ParserError
    m = raw.match(/"target"\s*:\s*"([^"]+)"/)
    ctx = { 'target' => m[1] } if m
  end
  ctx
end

def http_for(uri, timeout)
  http = Net::HTTP.new(uri.host, uri.port)
  http.use_ssl = uri.scheme == 'https'
  http.verify_mode = OpenSSL::SSL::VERIFY_NONE if http.use_ssl?
  http.open_timeout = timeout
  http.read_timeout = timeout
  http
end

def request(uri, method, headers, timeout)
  http = http_for(uri, timeout)
  klass = case method
          when :options then Net::HTTP::Options
          when :put then Net::HTTP::Put
          else Net::HTTP::Get
          end
  req = klass.new(uri.request_uri)
  req['User-Agent'] = 'WebMisconfigScanner/1.0 (cors, authorized testing)'
  headers.each { |k, v| req[k] = v }
  res = http.request(req)
  {
    method: method,
    status: res.code.to_i,
    headers: res.each_header.to_h,   # lower-case keys
    error: nil
  }
rescue StandardError => e
  { method: method, status: 0, headers: {}, error: e.class.name + ': ' + e.message }
end

ctx = read_context
target = ctx['target'].to_s
if target.empty?
  puts JSON.generate({ module: 'cors', ok: false, error: 'no target supplied' })
  exit 2
end

begin
  base = URI.parse(target)
  raise URI::InvalidURIError unless base.is_a?(URI::HTTP)
rescue URI::InvalidURIError
  puts JSON.generate({ module: 'cors', ok: false, target: target, error: 'invalid target URL' })
  exit 2
end

timeout = (ctx['timeout'] || 10).to_f
timeout = 10.0 if timeout <= 0 || timeout > 120
root = "#{base.scheme}://#{base.host}#{base.port && ![80, 443].include?(base.port) ? ":#{base.port}" : ''}/"
uri = URI.parse(root)

findings = []
observations = []

ATTACKER_ORIGINS.each do |origin|
  # --- actual request (GET with Origin) -----------------------------------
  get = request(uri, :get, { 'Origin' => origin, 'Accept' => '*/*' }, timeout)
  acao = get[:headers]['access-control-allow-origin']
  acac = get[:headers]['access-control-allow-credentials']
  vary = get[:headers]['vary'].to_s
  observations << {
    origin: origin,
    get_status: get[:status],
    allow_origin: acao,
    allow_credentials: acac,
    error: get[:error]
  }
  next unless acao

  if acao.strip == '*' && origin == 'null'
    # wildcard handled once below
    @wildcard = true
  end

  if acao.strip == '*'
    findings << {
      id: 'CORS-WILDCARD',
      title: 'CORS wildcard: Access-Control-Allow-Origin: *',
      severity: acac.to_s.downcase == 'true' ? 'high' : 'medium',
      category: 'cors',
      url: root,
      evidence: "Origin: #{origin} -> Access-Control-Allow-Origin: *" +
                (acac ? "; Access-Control-Allow-Credentials: #{acac}" : ''),
      remediation: 'Return an explicit allow-list of trusted origins instead of *; ' \
                   'never combine a wildcard with Access-Control-Allow-Credentials: true.',
      reference: 'https://portswigger.net/web-security/cors',
      cwe: 'CWE-942',
      cvss: acac.to_s.downcase == 'true' ? 8.1 : 5.3,
      module: 'cors'
    }
    break
  elsif acao.include?(origin)
    severity = acac.to_s.downcase == 'true' ? 'critical' : 'high'
    title = origin == 'null' ? 'CORS reflects the null origin' : 'CORS reflects an arbitrary origin'
    findings << {
      id: origin == 'null' ? 'CORS-NULL-ORIGIN' : 'CORS-REFLECTED-ORIGIN',
      title: title,
      severity: severity,
      category: 'cors',
      url: root,
      evidence: "Request with Origin: #{origin} was echoed back as " \
                "Access-Control-Allow-Origin: #{acao}" +
                (acac ? " and Access-Control-Allow-Credentials: #{acac}" : ''),
      remediation: 'Validate Origin against a strict allow-list. Reflecting any origin ' \
                   'while allowing credentials lets any site read authenticated responses.',
      reference: 'https://portswigger.net/web-security/cors/access-control-issues',
      cwe: 'CWE-942',
      cvss: severity == 'critical' ? 9.1 : 7.5,
      module: 'cors'
    }
    if acac.to_s.downcase == 'true' && !vary.downcase.include?('origin')
      findings << {
        id: 'CORS-MISSING-VARY',
        title: 'CORS response lacks Vary: Origin while reflecting the origin',
        severity: 'medium',
        category: 'cors',
        url: root,
        evidence: 'Access-Control-Allow-Origin is dynamic but Vary does not contain Origin; ' \
                  'shared caches can serve one site\'s CORS headers to another.',
        remediation: 'Add Vary: Origin to every response whose CORS headers depend on the request.',
        reference: 'https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Vary',
        cwe: 'CWE-525',
        cvss: 5.3,
        module: 'cors'
      }
    end
  end
end

# --- preflight ---------------------------------------------------------------
preflight_headers = {
  'Origin' => ATTACKER_ORIGINS[0],
  'Access-Control-Request-Method' => 'DELETE',
  'Access-Control-Request-Headers' => 'authorization, x-custom-header'
}
pre = request(uri, :options, preflight_headers, timeout)
if pre[:status] > 0 && pre[:status] < 500
  methods = pre[:headers]['access-control-allow-methods'].to_s.upcase
  headers_allowed = pre[:headers]['access-control-allow-headers'].to_s
  observations << { preflight: true, status: pre[:status],
                    methods: methods, headers: headers_allowed, error: pre[:error] }

  if methods =~ /\b(PUT|DELETE|PATCH)\b/ && pre[:headers]['access-control-allow-origin']
    findings << {
      id: 'CORS-DANGEROUS-METHODS',
      title: 'CORS preflight allows dangerous HTTP methods',
      severity: 'medium',
      category: 'cors',
      url: root,
      evidence: "OPTIONS preflight answered #{pre[:status]} with " \
                "Access-Control-Allow-Methods: #{methods}",
      remediation: 'Only allow the methods the API actually needs (GET, POST).',
      reference: 'https://portswigger.net/web-security/cors',
      cwe: 'CWE-942',
      cvss: 5.3,
      module: 'cors'
    }
  end
  if headers_allowed.strip == '*' && pre[:headers]['access-control-allow-credentials'].to_s.downcase == 'true'
    findings << {
      id: 'CORS-ANY-HEADER-WITH-CREDS',
      title: 'Preflight allows any request header together with credentials',
      severity: 'medium',
      category: 'cors',
      url: root,
      evidence: "Access-Control-Allow-Headers: * and Access-Control-Allow-Credentials: true",
      remediation: 'List the exact headers that are needed instead of *.',
      reference: 'https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Access-Control-Allow-Headers',
      cwe: 'CWE-942',
      cvss: 5.3,
      module: 'cors'
    }
  end
end

puts JSON.generate({
  module: 'cors',
  ok: true,
  target: root,
  data: {
    observations: observations,
    preflight_supported: pre[:status] > 0 && pre[:status] < 500
  },
  findings: findings
})
