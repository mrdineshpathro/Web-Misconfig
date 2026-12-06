#!/usr/bin/perl
# ============================================================================
#  robots_parser.pl - robots.txt / sitemap.xml analyser
#  Part of WebMisconfigurationScanner by mrdineshpathro. AUTHORIZED TESTING ONLY.
#
#  What it reports (all from plain GET requests, no crawling):
#    * Disallow/Allow entries that reveal admin panels, backups or staging
#      paths ("security by obscurity" - the very paths an attacker reads first)
#    * rules that allow everything, or a missing robots.txt altogether
#    * Sitemap: directives (counted, same-host only) and /.well-known/security.txt
#    * sitemap.xml contents: number of URLs, off-host entries, sensitive paths
#
#  Input : {"target":"https://example.com"} on stdin
#  Output: one JSON object on stdout
#
#  Run: perl modules/robots_parser.pl <<< '{"target":"https://example.com"}'
#  Dependencies: core Perl only (IO::Socket::SSL + Net::SSLeay for https,
#  which are in Kali's default perl installation).
# ============================================================================
use strict;
use warnings;
use JSON::PP qw();
use Time::HiRes qw(time);

# TLS support is optional at run time: plain HTTP works with core Perl only.
# install.sh installs libio-socket-ssl-perl (and Kali ships it by default).
my $HAVE_SSL = 0;
BEGIN {
    eval { require IO::Socket::SSL; IO::Socket::SSL->import(); $HAVE_SSL = 1; 1 };
}

my $json = JSON::PP->new->utf8->canonical;

# ---------------------------------------------------------------- read input
my $input = do { local $/; <STDIN> // '' };
my ($target) = $input =~ /"target"\s*:\s*"([^"]+)"/;
$target = $ARGV[0] unless $target;
unless ($target) {
    print $json->encode({ module => 'robots', ok => JSON::PP::false,
                          error => 'no target supplied' }), "\n";
    exit 2;
}

my ($scheme, $host, $port) = $target =~ m{^(https?)://([^/:]+)(?::(\d+))?};
unless ($host) {
    print $json->encode({ module => 'robots', ok => JSON::PP::false,
                          error => 'could not parse target URL' }), "\n";
    exit 2;
}
$port ||= ($scheme eq 'https' ? 443 : 80);

# ------------------------------------------------------------------- fetch
sub fetch {
    my ($url, %opt) = @_;
    my $timeout = $opt{timeout} || 8;
    my $max = $opt{max} || 200_000;
    my ($s, $h, $p, $path) = $url =~ m{^(https?)://([^/:]+)(?::(\d+))?(/.*)?$};
    return { ok => 0, error => 'bad url', url => $url } unless $h;
    $p = ($s eq 'https' ? 443 : 80) unless $p;
    $path = '/' unless defined $path && length $path;

    my $t0 = time;
    my $sock;
    if ($s eq 'https') {
        return { ok => 0, url => $url,
                 error => 'https needs IO::Socket::SSL (apt install libio-socket-ssl-perl)'
        } unless $HAVE_SSL;
        $sock = IO::Socket::SSL->new(
            PeerHost        => $h,
            PeerPort        => $p,
            SSL_verify_mode => 0,
            SSL_hostname    => $h,
            Timeout         => $timeout,
        );
        no warnings 'once';
        my $ssl_err = $IO::Socket::SSL::SSL_ERROR;
        return { ok => 0, error => "connect failed: $ssl_err", url => $url } unless $sock;
    } else {
        require IO::Socket::INET;
        $sock = IO::Socket::INET->new(
            PeerHost => $h, PeerPort => $p, Proto => 'tcp', Timeout => $timeout,
        );
        return { ok => 0, error => 'connect failed', url => $url } unless $sock;
    }

    my $req = "GET $path HTTP/1.1\r\n"
            . "Host: $h\r\n"
            . "User-Agent: WebMisconfigScanner/1.0 (robots, authorized testing)\r\n"
            . "Accept: */*\r\nConnection: close\r\n\r\n";
    print {$sock} $req;

    my $raw = '';
    while (length($raw) < $max) {
        my $n = sysread($sock, my $buf, 8192);
        last unless $n && $n > 0;
        $raw .= $buf;
    }
    close $sock;
    return { ok => 0, error => 'empty response', url => $url } unless length $raw;

    my ($head, $body) = split /\r?\n\r?\n/, $raw, 2;
    my ($status) = $head =~ m{^HTTP/\d\.\d\s+(\d{3})};
    my %headers;
    for my $line (split /\r?\n/, $head) {
        $headers{lc $1} = $2 if $line =~ /^([A-Za-z-]+):\s*(.*?)\s*$/;
    }
    # de-chunk if needed
    if (($headers{'transfer-encoding'} // '') =~ /chunked/) {
        my $out = '';
        my $rest = $body // '';
        while ($rest =~ s/^([0-9a-fA-F]+)[^\r\n]*\r?\n//) {
            my $len = hex $1;
            last if $len == 0;
            $out .= substr($rest, 0, $len);
            substr($rest, 0, $len + 2, '');
        }
        $body = $out;
    }
    return {
        ok      => 1,
        url     => $url,
        status  => $status || 0,
        headers => \%headers,
        body    => $body // '',
        elapsed_ms => int((time - $t0) * 1000),
    };
}

# Sensitive keywords we look for in published paths.
my @SENSITIVE = (
    [qr{admin|administrator|wp-admin|manager|controlpanel|cp/}i, 'admin interface'],
    [qr{backup|\.bak|\.old|\.zip|\.tar|\.sql|dump}i,              'backup or dump'],
    [qr{config|\.env|settings|secret|credential|password}i,       'configuration or secret'],
    [qr{staging|dev|test|debug|internal|private}i,                'staging/debug area'],
    [qr{api/v\d|graphql|swagger|openapi}i,                        'API surface'],
    [qr{phpinfo|server-status|\.git|\.svn|\.hg}i,                 'well-known misconfig path'],
    [qr{login|signin|auth|sso}i,                                  'authentication endpoint'],
);

my @findings;
my @paths;          # every published path, for the report data
my @sitemaps;
my $robots_status = 0;

# --------------------------------------------------------------- robots.txt
my $robots = fetch("$scheme://$host:$port/robots.txt");
$robots_status = $robots->{status} // 0;

if ($robots->{ok} && $robots->{status} == 200 && $robots->{body} =~ /\S/) {
    my $group     = '';
    my $in_group  = 0;
    my $disallows = 0;
    my $allows    = 0;
    for my $line (split /\r?\n/, $robots->{body}) {
        $line =~ s/#.*$//;
        next unless $line =~ /\S/;
        my ($key, $value) = $line =~ /^\s*([A-Za-z-]+)\s*:\s*(.*?)\s*$/;
        next unless $key;
        $key = lc $key;
        if ($key eq 'user-agent') {
            $group = $value;
            $in_group = ($value eq '*') ? 1 : 0;
            next;
        }
        next unless $in_group;
        if ($key eq 'disallow' || $key eq 'allow') {
            $key eq 'disallow' ? $disallows++ : $allows++;
            next unless length $value;
            next if $value eq '/';
            push @paths, { kind => $key, path => $value, agent => $group };
        } elsif ($key eq 'sitemap') {
            push @sitemaps, $value if $value =~ m{^https?://};
        }
    }

    if ($disallows == 0 && $allows == 0) {
        push @findings, {
            id       => 'ROBOTS-EMPTY',
            title    => 'robots.txt publishes no rule (does not hide anything)',
            severity => 'info',
            evidence => 'robots.txt returned 200 but contains no Allow/Disallow entries',
        };
    }
    if ($allows && $disallows == 0) {
        push @findings, {
            id       => 'ROBOTS-ALLOW-ALL',
            title    => 'robots.txt only contains Allow rules',
            severity => 'info',
            evidence => "$allows Allow rule(s), no Disallow rules",
        };
    }

    # Sensitive paths advertised in robots.txt
    my %seen;
    for my $entry (@paths) {
        next if $seen{ $entry->{path} }++;
        for my $rule (@SENSITIVE) {
            my ($rx, $label) = @$rule;
            next unless $entry->{path} =~ $rx;
            push @findings, {
                id          => 'ROBOTS-DISCLOSE-' . uc($entry->{kind}),
                title       => "robots.txt advertises a sensitive path ($label)",
                severity    => ($label eq 'backup or dump' || $label eq 'configuration or secret')
                               ? 'medium' : 'low',
                evidence    => "User-agent: $entry->{agent} / " . uc($entry->{kind})
                               . ": $entry->{path}",
                remediation => 'Treat robots.txt as public. Remove the entry and rely on '
                             . 'authentication; assume every listed path is known to attackers.',
                reference   => 'https://owasp.org/www-project-top-ten/2017/A6_2017-Security_Misconfiguration',
                cwe         => 'CWE-538',
                cvss        => 5.3,
            };
            last;   # one finding per path is enough
        }
    }
} else {
    my $why = $robots->{ok} ? "HTTP $robots->{status}" : ($robots->{error} // 'unreachable');
    push @findings, {
        id       => 'ROBOTS-MISSING',
        title    => 'robots.txt not published',
        severity => 'info',
        evidence => "GET $scheme://$host:$port/robots.txt -> $why",
        remediation => 'Publish a robots.txt that references the sitemap and does not '
                     . 'reveal internal paths (this is not a security control).',
    };
}

# ---------------------------------------------------------------- sitemap(s)
my @sitemap_reports;
for my $sm_url (uniq(@sitemaps, "$scheme://$host:$port/sitemap.xml")) {
    my $sm = fetch($sm_url, max => 500_000);
    next unless $sm->{ok} && $sm->{status} == 200;
    next unless $sm->{body} =~ /<(urlset|sitemapindex)/i;
    my @locs = $sm->{body} =~ m{<loc>\s*([^<]+?)\s*</loc>}gi;
    my $offhost = 0;
    my @sensitive_hits;
    for my $loc (@locs) {
        $offhost++ unless $loc =~ m{://\Q$host\E[:/]};
        for my $rule (@SENSITIVE) {
            if ($loc =~ $rule->[0]) {
                push @sensitive_hits, $loc;
                last;
            }
        }
    }
    push @sitemap_reports, {
        url           => $sm_url,
        entries       => scalar(@locs),
        off_host      => $offhost,
        sensitive_hits => [ @sensitive_hits[0 .. ($#sensitive_hits < 4 ? $#sensitive_hits : 4)] ],
    };
    if ($offhost) {
        push @findings, {
            id       => 'SITEMAP-OFFHOST',
            title    => 'sitemap.xml lists URLs of other hosts',
            severity => 'low',
            evidence => "$sm_url lists $offhost off-host URL(s) out of " . scalar(@locs),
            remediation => 'Keep sitemap.xml scoped to your own origins.',
        };
    }
    if (@sensitive_hits) {
        push @findings, {
            id       => 'SITEMAP-SENSITIVE',
            title    => 'sitemap.xml exposes administrative or backup URLs',
            severity => 'medium',
            evidence => join(', ', @sensitive_hits[0 .. ($#sensitive_hits > 2 ? 2 : $#sensitive_hits)]),
            remediation => 'Remove internal URLs from the public sitemap.',
            reference   => 'https://owasp.org/www-project-top-ten/2017/A6_2017-Security_Misconfiguration',
            cwe         => 'CWE-538',
            cvss        => 5.3,
        };
    }
}

# ------------------------------------------------------- security.txt (bonus)
my $sectxt = fetch("$scheme://$host:$port/.well-known/security.txt", max => 20_000);
my %sectxt_data;
if ($sectxt->{ok} && $sectxt->{status} == 200 && $sectxt->{body} =~ /Contact:/i) {
    for my $line (split /\r?\n/, $sectxt->{body}) {
        if ($line =~ /^\s*(Contact|Expires|Policy|Encryption)\s*:\s*(.+)$/i) {
            $sectxt_data{lc $1} = $2;
        }
    }
    if (!$sectxt_data{expires}) {
        push @findings, {
            id       => 'SECURITYTXT-NO-EXPIRES',
            title    => 'security.txt has no Expires field',
            severity => 'info',
            evidence => 'security.txt found without an Expires: directive',
            remediation => 'Add Expires: (RFC 9116) and keep it less than one year out.',
        };
    }
} else {
    push @findings, {
        id       => 'SECURITYTXT-MISSING',
        title    => 'No /.well-known/security.txt (no published security contact)',
        severity => 'info',
        evidence => 'GET /.well-known/security.txt did not return a valid file',
        remediation => 'Publish an RFC 9116 security.txt so researchers can report issues.',
        reference => 'https://www.rfc-editor.org/rfc/rfc9116',
    };
}

sub uniq { my %s; grep { !$s{$_}++ } @_ }

# --------------------------------------------------------------------- emit
for my $f (@findings) {
    $f->{category} //= 'exposure';
    $f->{module}   //= 'robots';
    $f->{url}      //= "$scheme://$host:$port/robots.txt";
}

print $json->encode({
    module  => 'robots',
    ok      => JSON::PP::true,
    target  => "$scheme://$host:$port/",
    data    => {
        robots_status => $robots_status,
        paths         => [ @paths[0 .. ($#paths > 29 ? 29 : $#paths)] ],  # cap output
        sitemaps      => \@sitemap_reports,
        security_txt  => \%sectxt_data,
    },
    findings => \@findings,
}), "\n";
