"""WebMisconfigScanner core package.

Pure standard-library implementation (http.client + ssl) so the tool runs on a
fresh Kali install with no pip dependencies. All third-party language modules
(C, C++, Go, Rust, JS, Perl, Ruby, PHP, PowerShell, NASM) are invoked through
subprocess and must emit JSON on stdout.
"""

__version__ = "2.0.0"
TOOL_NAME = "Web Misconfiguration Scanner"
