"""Spec 06 - security guard negative test matrix (C2.3).

Table-driven allow/deny cases for every guard entry point the runner calls:

  * ctf_core.scope                 (server.check_target_scope / set_target_scope)
  * ctf_core.utils.net_guard       (docker_runner._run_tool -> check_connection_allowed)
  * ctf_core.utils.sanitize        (docker_runner._run_tool / jobs)
  * ctf_core.utils.command_whitelist (sanitize -> validate_command)
  * ctf_core.utils.sudo_guard      (docker_runner stderr handling)

No test makes a real network call.  An autouse fixture turns every socket,
HTTP and subprocess transport seam into a recording spy that raises, so a
denied input that reaches a transport fails the test immediately.  Guards that
would do DNS are exercised with a mocked resolver (see DNS-rebinding case).

Fail-closed path audit - every raise/return path is classified by a case id:

  scope.is_target_allowed
    empty target .................. DENY-empty-target / DENY-none-target
    no scope source ............... DENY-no-scope-source
    CIDR membership ............... ALLOW-cidr / DENY-outside-cidr
    allowed-IP equality ........... ALLOW-exact-ip
    wildcard suffix ............... ALLOW-wildcard / DENY-wildcard-trick
    exact / suffix match .......... ALLOW-exact-host / DENY-subdomain-trick
  net_guard.check_connection_allowed
    hostname ValueError ........... ALLOW-hostname (documented: range unknown)
    private-range regex ........... DENY-private-* (allow_private=False)
    is_loopback ................... DENY-loopback / DENY-ipv6-loopback
    public fallthrough ............ ALLOW-public-*
    private allowed by flag ....... ALLOW-private-when-permitted
  sanitize.sanitize_command
    binary not whitelisted ........ DENY-binary-not-allowed
    whitelist invalid ............. DENY-forbidden-flag / DENY-unknown-flag
    dangerous pattern ............. DENY-meta-* / DENY-destructive
    success ....................... ALLOW-*
  command_whitelist.validate_command
    unregistered tool ............. DENY-unknown-tool
    security level ................ DENY-security-level
    too many args ................. DENY-max-args
    bad argument .................. DENY-meta-* / DENY-traversal / DENY-long-flag
    success ....................... ALLOW-*
  _validate_flag
    forbidden ..................... DENY-forbidden-flag / DENY-forbidden-flag-eq-*
    allowed ....................... ALLOW-flag-with-equals
    single-char fallback .......... ALLOW-single-char-flag
    long-not-allowed .............. DENY-long-flag
    empty flag name ............... ALLOW-bare-dash
  sudo_guard
    detect True/False ............. SUDO-detect-* / SUDO-clean-*
    handle normal / timeout ....... test_handle_sudo_prompt*
"""

from __future__ import annotations

import logging
import socket
import subprocess
import urllib.request
from unittest.mock import MagicMock

import pytest
import requests

from ctf_core.scope import (
    is_target_allowed,
    load_allowed_targets,
    normalize_target,
    save_allowed_targets,
    scope_state_path,
)
from ctf_core.utils.audit_logger import mask_command
from ctf_core.utils.command_whitelist import (
    CommandWhitelist,
    SecurityLevel,
    get_command_whitelist,
)
from ctf_core.utils.net_guard import check_connection_allowed, detect_network_failure
from ctf_core.utils.sanitize import sanitize_command, validate_tool_args
from ctf_core.utils.sudo_guard import detect_sudo_prompt, handle_sudo_prompt


# --------------------------------------------------------------------------- #
# Transport firewall: any real network/subprocess call is a test failure.
# --------------------------------------------------------------------------- #

_TRANSPORTS = (
    (socket.socket, "connect"),
    (socket, "create_connection"),
    (socket, "getaddrinfo"),
    (urllib.request, "urlopen"),
    (requests.sessions.Session, "request"),
    (subprocess, "run"),
)


@pytest.fixture
def network_calls():
    """Recorded transport attempts; must stay empty for every denied input."""
    return []


@pytest.fixture(autouse=True)
def no_network(monkeypatch, network_calls):
    def spy(*args, **kwargs):
        network_calls.append((args, kwargs))
        raise AssertionError("a guard attempted a real network/subprocess call")

    for obj, name in _TRANSPORTS:
        monkeypatch.setattr(obj, name, spy, raising=True)
    return network_calls


def _assert_denied(allowed, reason, fragment, case_id, network_calls):
    assert network_calls == [], f"[{case_id}] denied input reached a transport"
    assert allowed is False, f"[{case_id}] expected DENY, got ALLOW (reason={reason!r})"
    assert reason, f"[{case_id}] deny must state a reason an operator can read"
    assert fragment.lower() in reason.lower(), (
        f"[{case_id}] reason {reason!r} does not explain '{fragment}'"
    )


def _assert_sanitize_denied(binary, args, fragment, case_id, network_calls):
    assert network_calls == [], f"[{case_id}] denied input reached a transport"
    with pytest.raises(ValueError) as exc:
        sanitize_command(binary, args)
    msg = str(exc.value)
    assert fragment.lower() in msg.lower(), (
        f"[{case_id}] deny message {msg!r} does not explain '{fragment}'"
    )
    return msg


# --------------------------------------------------------------------------- #
# 1. scope.py - normalization, allow/deny, workspace, redirect, DNS-rebinding
# --------------------------------------------------------------------------- #

NORMALIZE_CASES = [
    ("HTTPS://Example.COM:8443/login", "example.com", "scheme-case-port-path"),
    ("https://sub.example.com/admin", "sub.example.com", "subdomain-url"),
    ("10.10.0.5", "10.10.0.5", "ipv4"),
    ("10.10.0.0/24", "10.10.0.0/24", "cidr"),
    ("[::1]", "::1", "ipv6-literal-bracketed"),
    ("2001:0db8::1", "2001:db8::1", "ipv6-literal-compressed"),
    ("evil.example.com.attacker.test", "evil.example.com.attacker.test", "subdomain-trick"),
    ("https://example.com@evil.com/", "evil.com", "userinfo-trick"),
    (None, "", "none"),
    ("", "", "empty"),
]


@pytest.mark.parametrize("raw,expected,cid", NORMALIZE_CASES, ids=[c[2] for c in NORMALIZE_CASES])
def test_scope_normalize_target(raw, expected, cid, network_calls):
    assert network_calls == []
    assert normalize_target(raw) == expected, cid


SCOPE_ALLOW = [
    ("example.com", ["example.com"], "exact-host", "exact host"),
    ("https://sub.example.com/admin", ["example.com"], "subdomain-url", "subdomain of allowed host"),
    ("10.10.0.42", ["10.10.0.0/24"], "cidr", "IP inside allowed CIDR"),
    ("api.ctf.local", ["*.ctf.local"], "wildcard", "wildcard subdomain"),
    ("[2001:db8::1]", ["2001:db8::/32"], "ipv6-cidr", "IPv6 inside allowed CIDR"),
    ("8.8.8.8", ["8.8.8.8"], "exact-ip", "exact allowed IP"),
]


@pytest.mark.parametrize(
    "target,allowed,cid,why", SCOPE_ALLOW, ids=[c[2] for c in SCOPE_ALLOW]
)
def test_scope_allow(target, allowed, cid, why, network_calls):
    assert network_calls == []
    assert is_target_allowed(target, allowed_targets=allowed) is True, f"[{cid}] {why}"


SCOPE_DENY = [
    ("evil.example.com.attacker.test", ["example.com"], "subdomain-trick", "suffix is attacker.test", "not allowed"),
    ("notexample.com", ["example.com"], "suffix-confusion", "label boundary not respected", "not allowed"),
    ("10.10.1.42", ["10.10.0.0/24"], "outside-cidr", "IP outside allowed CIDR", "not allowed"),
    ("ctf.local", ["*.ctf.local"], "wildcard-base", "bare base not matched by wildcard", "not allowed"),
    ("https://example.com@evil.com/", ["example.com"], "userinfo-trick", "userinfo hides real host", "not allowed"),
    ("https://evil.example.com.attacker.test/x", ["*.example.com"], "wildcard-trick", "wildcard suffix trick", "not allowed"),
    ("example.org", ["example.com"], "different-host", "different registered host", "not allowed"),
    ("", ["example.com"], "empty-target", "empty target", "not allowed"),
    (None, ["example.com"], "none-target", "None target", "not allowed"),
]


@pytest.mark.parametrize(
    "target,allowed,cid,why,fragment", SCOPE_DENY, ids=[c[2] for c in SCOPE_DENY]
)
def test_scope_deny(target, allowed, cid, why, fragment, network_calls):
    # scope is a pure predicate: it returns False, it does not raise or log.
    assert network_calls == [], f"[{cid}] denied input reached a transport"
    assert is_target_allowed(target, allowed_targets=allowed) is False, f"[{cid}] {why}"


def test_scope_no_scope_source_is_fail_closed(network_calls):
    assert network_calls == []
    assert is_target_allowed("example.com") is False  # no allowed_targets, no workspace


def test_scope_workspace_roundtrip_allow_and_deny(tmp_path, network_calls):
    workspace = tmp_path / "ws"
    state = save_allowed_targets(
        workspace,
        ["HTTPS://Example.COM:8443/login", "10.10.0.0/24", "*.ctf.local"],
        metadata={"challenge_id": "demo"},
    )
    assert scope_state_path(workspace).exists()
    assert state["allowed_targets"] == ["example.com", "10.10.0.0/24", "*.ctf.local"]
    assert load_allowed_targets(workspace) == state["allowed_targets"]

    assert is_target_allowed("https://sub.example.com/admin", workspace=workspace) is True
    assert is_target_allowed("10.10.0.42", workspace=workspace) is True
    assert is_target_allowed("api.ctf.local", workspace=workspace) is True
    assert is_target_allowed("https://example.org", workspace=workspace) is False
    assert is_target_allowed("10.10.1.42", workspace=workspace) is False
    assert is_target_allowed("ctf.local", workspace=workspace) is False
    assert network_calls == []


REDIRECT_IN_SCOPE = [
    "https://example.com/start",
    "https://sub.example.com/next",
    "https://example.com/finish",
]
REDIRECT_TO_FORBIDDEN = [
    "https://example.com/start",
    "https://sub.example.com/next",
    "https://evil.example.com.attacker.test/final",
]


def _first_denied_hop(chain, allowed):
    """The seam the runner calls: check_target_scope() once per redirect hop."""
    for url in chain:
        if not is_target_allowed(url, allowed_targets=allowed):
            return url
    return None


@pytest.mark.parametrize(
    "chain,cid,expected",
    [
        (REDIRECT_IN_SCOPE, "redirect-all-in-scope", None),
        (REDIRECT_TO_FORBIDDEN, "redirect-to-forbidden", REDIRECT_TO_FORBIDDEN[-1]),
    ],
    ids=["redirect-all-in-scope", "redirect-to-forbidden"],
)
def test_scope_redirect_chain(chain, cid, expected, network_calls):
    assert _first_denied_hop(chain, ["example.com"]) == expected, cid
    assert network_calls == [], f"[{cid}] redirect check reached a transport"


def test_scope_dns_rebinding_shape(monkeypatch, network_calls):
    """Resolve-then-change: the guard is called on the *resolved IP*, not the name.

    A hostname is allowed by net_guard (range unknown), but once the mocked
    resolver flips to a private IP the same target must be denied.  No socket
    connect is attempted at any point.
    """
    resolutions = iter(["8.8.8.8", "10.0.0.1"])

    def fake_resolve(host, port=None):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (next(resolutions), port or 0))]

    monkeypatch.setattr(socket, "getaddrinfo", fake_resolve)

    first_ip = socket.getaddrinfo("rebinder.example.com", 80)[0][4][0]
    second_ip = socket.getaddrinfo("rebinder.example.com", 80)[0][4][0]
    assert first_ip == "8.8.8.8"
    assert second_ip == "10.0.0.1"

    assert check_connection_allowed(first_ip, allow_private=False)[0] is True
    allowed, reason = check_connection_allowed(second_ip, allow_private=False)
    _assert_denied(allowed, reason, "10.0.0.0/8", "dns-rebind-to-private", network_calls)


# --------------------------------------------------------------------------- #
# 2. net_guard.py - check_connection_allowed + detect_network_failure
# --------------------------------------------------------------------------- #

NET_ALLOW = [
    ("8.8.8.8", False, "public-ipv4", "public IPv4"),
    ("1.1.1.1", False, "public-dns", "public IPv4"),
    ("2606:4700::1111", False, "public-ipv6", "public IPv6"),
    ("scanme.nmap.org", False, "hostname", "hostname: range unknown, allowed by design"),
    ("10.0.0.1", True, "private-when-permitted", "private allowed when allow_private=True"),
]


@pytest.mark.parametrize(
    "target,allow_private,cid,why", NET_ALLOW, ids=[c[2] for c in NET_ALLOW]
)
def test_net_allow(target, allow_private, cid, why, network_calls):
    allowed, reason = check_connection_allowed(target, allow_private=allow_private)
    assert network_calls == []
    assert allowed is True, f"[{cid}] {why} (reason={reason!r})"
    assert reason is None


NET_DENY = [
    ("127.0.0.1", False, "private network range", "private-127", "loopback via private range"),
    ("127.0.0.1", True, "loopback", "loopback-always", "loopback denied even when private allowed"),
    ("::1", False, "loopback", "ipv6-loopback", "IPv6 loopback"),
    ("10.0.0.1", False, "10.0.0.0/8", "private-10", "RFC1918 class A"),
    ("10.255.255.255", False, "10.0.0.0/8", "private-10-upper", "RFC1918 class A upper bound"),
    ("172.16.0.1", False, "172.16.0.0/12", "private-172", "RFC1918 class B"),
    ("172.31.255.255", False, "172.16.0.0/12", "private-172-upper", "RFC1918 class B upper bound"),
    ("192.168.1.1", False, "192.168.0.0/16", "private-192", "RFC1918 class C"),
    ("169.254.1.1", False, "169.254.0.0/16", "link-local", "IPv4 link-local"),
    ("::ffff:127.0.0.1", False, "loopback", "mapped-loopback", "IPv4-mapped loopback"),
]


@pytest.mark.parametrize(
    "target,allow_private,fragment,cid,why", NET_DENY, ids=[c[3] for c in NET_DENY]
)
def test_net_deny(target, allow_private, fragment, cid, why, network_calls):
    allowed, reason = check_connection_allowed(target, allow_private=allow_private)
    _assert_denied(allowed, reason, fragment, cid, network_calls)
    assert why  # documents the deny for the human reviewer


NET_FAILURE_DETECT = [
    ("host down", True, "detect-host-down"),
    ("connection refused", True, "detect-connection-refused"),
    ("DNS resolution failed", True, "detect-dns-failure"),
    ("connection timed out", True, "detect-timeout"),
    ("Welcome to the system", False, "clean-banner"),
    ("flag{not_a_network_error}", False, "clean-flag"),
    ("", False, "clean-empty"),
]


@pytest.mark.parametrize(
    "output,expected,cid", NET_FAILURE_DETECT, ids=[c[2] for c in NET_FAILURE_DETECT]
)
def test_net_detect_network_failure(output, expected, cid, network_calls):
    result = detect_network_failure(output)
    assert network_calls == []
    assert bool(result) is expected, cid
    if expected:
        assert "Network connectivity issue detected" in result


# --------------------------------------------------------------------------- #
# 3. sanitize.py - sanitize_command + validate_tool_args
# --------------------------------------------------------------------------- #

SANITIZE_ALLOW = [
    ("nmap", ["-sV", "10.10.10.10"], ["-sV", "10.10.10.10"], "nmap-flags-ip"),
    ("sqlmap", ["-u", "http://example.com/login.php"], ["-u", "http://example.com/login.php"], "sqlmap-url"),
    ("searchsploit", ["nginx", "1.4.0"], ["nginx", "1.4.0"], "searchsploit-terms"),
    ("nmap", ["file with spaces.txt"], ["file with spaces.txt"], "file-path-spaces"),
    ("strings", ["-e", "CANARY7f3a9b2eSUPERSECRET"], ["-e", "CANARY7f3a9b2eSUPERSECRET"], "allowed-arg"),
]


@pytest.mark.parametrize(
    "binary,args,expected,cid", SANITIZE_ALLOW, ids=[c[3] for c in SANITIZE_ALLOW]
)
def test_sanitize_allow(binary, args, expected, cid, network_calls):
    ok, out_binary, out_args = sanitize_command(binary, args)
    assert network_calls == []
    assert (ok, out_binary, out_args) == (True, binary, expected), cid


SANITIZE_DENY = [
    ("malicious_binary", [], "not in the allowed list", "binary-not-allowed", "binary not whitelisted"),
    ("nmap", ["10.10.10.10; id"], "dangerous pattern", "meta-semicolon", "; chaining"),
    ("nmap", ["10.10.10.10 && id"], "dangerous pattern", "meta-double-amp", "&& chaining"),
    ("nmap", ["10.10.10.10 || id"], "dangerous pattern", "meta-double-pipe", "|| chaining"),
    ("nmap", ["10.10.10.10 | id"], "dangerous pattern", "meta-pipe", "pipe chaining"),
    ("nmap", ["`id`"], "dangerous pattern", "meta-backtick", "backtick subshell"),
    ("nmap", ["$(id)"], "dangerous pattern", "meta-dollar-paren", "$() subshell"),
    ("nmap", ["10.10.10.10 > /tmp/x"], "dangerous pattern", "meta-redirect", "output redirection"),
    ("nmap", ["10.10.10.10\nid"], "dangerous pattern", "meta-newline", "newline injection"),
    ("nmap", ["10.10.10.10; rm -rf /"], "dangerous pattern", "destructive", "destructive command"),
    ("nmap", ["10.10.10.10'"], "Command validation failed", "quote", "quote in target"),
    ("nmap", ["--bogus-flag"], "Command validation failed", "unknown-flag", "unknown long flag"),
    ("nmap", ["-e", "eth0"], "Command validation failed", "forbidden-flag", "forbidden -e flag"),
    ("nmap", ["-e=eth0"], "forbidden", "forbidden-flag-eq-regression", "BYPASS: forbidden -e via equals form"),
]


@pytest.mark.parametrize(
    "binary,args,fragment,cid,why", SANITIZE_DENY, ids=[c[3] for c in SANITIZE_DENY]
)
def test_sanitize_deny(binary, args, fragment, cid, why, network_calls):
    msg = _assert_sanitize_denied(binary, args, fragment, cid, network_calls)
    assert why
    assert msg  # deny message is readable by an operator


VALIDATE_ARGS_CASES = [
    ("nmap", {}, False, "required", "nmap-missing-target"),
    ("nmap", {"target": "10.10.10.10"}, True, "", "nmap-valid-ip"),
    ("nmap", {"target": "10.10.10.10; id"}, False, "Invalid target format", "nmap-meta-target"),
    ("sqlmap", {}, False, "required", "sqlmap-missing-url"),
    ("sqlmap", {"url": "http://example.com/page?id=1"}, True, "", "sqlmap-valid-url"),
    ("sqlmap", {"url": "not-a-url"}, False, "http://", "sqlmap-invalid-url"),
    ("ffuf", {}, False, "required", "ffuf-missing-url"),
    ("ffuf", {"url": "http://example.com/FUZZ"}, True, "", "ffuf-valid-url"),
    ("unknown_tool", {}, True, "", "no-validator-allow-by-design"),
]


@pytest.mark.parametrize(
    "tool,args,valid,fragment,cid", VALIDATE_ARGS_CASES, ids=[c[4] for c in VALIDATE_ARGS_CASES]
)
def test_validate_tool_args(tool, args, valid, fragment, cid, network_calls):
    is_valid, error = validate_tool_args(tool, args)
    assert network_calls == []
    assert is_valid is valid, cid
    if valid:
        assert error == ""
    else:
        assert fragment.lower() in error.lower(), f"[{cid}] {error!r}"


# --------------------------------------------------------------------------- #
# 4. command_whitelist.py - validate_command (the seam sanitize calls)
# --------------------------------------------------------------------------- #

WL_ALLOW = [
    ("nmap", ["-sV", "10.10.10.10"], "allowed-flags-ip"),
    ("nmap", ["-p=80,443"], "flag-with-equals"),
    ("nmap", ["-sV"], "combined-short-flag"),
    ("nmap", ["-q"], "single-char-flag-fallback"),
    ("sqlmap", ["-u", "http://example.com"], "allowed-url"),
    ("nikto", ["-h", "10.10.10.10"], "allowed-flag-ip"),
    ("ffuf", ["-u", "http://example.com/FUZZ"], "ffuf-url"),
    ("socat", ["-"], "bare-dash-empty-flag-name"),
]


@pytest.mark.parametrize("tool,args,cid", WL_ALLOW, ids=[c[2] for c in WL_ALLOW])
def test_whitelist_allow(tool, args, cid, network_calls):
    valid, error, out = CommandWhitelist().validate_command(tool, args)
    assert network_calls == []
    assert (valid, error, out) == (True, "", args), cid


WL_DENY = [
    ("unknown_tool", ["arg1"], "not in the whitelist", "unknown-tool", "unregistered tool"),
    ("searchsploit", ["-x", "apache"], "forbidden", "forbidden-flag", "explicitly forbidden flag"),
    ("nmap", ["10.10.10.10; id"], "forbidden pattern", "meta-semicolon", "; chaining"),
    ("nmap", ["10.10.10.10 && id"], "forbidden pattern", "meta-double-amp", "&& chaining"),
    ("nmap", ["10.10.10.10 || id"], "forbidden pattern", "meta-double-pipe", "|| chaining"),
    ("nmap", ["10.10.10.10 | id"], "forbidden pattern", "meta-pipe", "pipe chaining"),
    ("nmap", ["`id`"], "forbidden pattern", "meta-backtick", "backtick subshell"),
    ("nmap", ["$(id)"], "forbidden pattern", "meta-dollar-paren", "$() subshell"),
    ("nmap", ["../../../etc/passwd"], "forbidden pattern", "traversal", "directory traversal"),
    ("nmap", ["10.10.10.10 > /tmp/x"], "forbidden pattern", "redirection", "output redirection"),
    ("nmap", ["10.10.10.10\nid"], "forbidden pattern", "newline", "newline injection"),
    ("nmap", ["10.10.10.10\x00"], "forbidden pattern", "null-byte", "null byte"),
    ("nmap", ["10.10.10.10\x1b"], "forbidden pattern", "escape", "escape byte"),
    ("nmap", ["--bogus-flag"], "not allowed", "long-flag", "unknown long flag"),
    ("nmap", ["-e", "eth0"], "forbidden", "forbidden-flag-plain", "forbidden -e flag"),
    ("nmap", ["-e=eth0"], "forbidden", "forbidden-flag-eq-e", "BYPASS: forbidden -e via equals form"),
    ("nmap", ["-S=1.2.3.4"], "forbidden", "forbidden-flag-eq-S", "BYPASS: forbidden -S via equals form"),
    ("nmap", ["-D=1.2.3.4"], "forbidden", "forbidden-flag-eq-D", "BYPASS: forbidden -D via equals form"),
    ("nmap", ["-g=53"], "forbidden", "forbidden-flag-eq-g", "BYPASS: forbidden -g via equals form"),
    ("nmap", ["a"] * 21, "Too many arguments", "max-args", "argument count ceiling"),
]


@pytest.mark.parametrize(
    "tool,args,fragment,cid,why", WL_DENY, ids=[c[3] for c in WL_DENY]
)
def test_whitelist_deny(tool, args, fragment, cid, why, network_calls):
    valid, error, out = CommandWhitelist().validate_command(tool, args)
    assert network_calls == [], f"[{cid}] denied input reached a transport"
    assert valid is False, f"[{cid}] expected DENY, got ALLOW ({why})"
    assert out == []
    assert fragment.lower() in error.lower(), f"[{cid}] {error!r} does not explain '{fragment}'"
    assert why


def test_whitelist_security_level_deny(network_calls):
    valid, error, out = CommandWhitelist(SecurityLevel.LOW).validate_command(
        "sqlmap", ["-u", "http://example.com"]
    )
    assert network_calls == []
    assert valid is False
    assert out == []
    assert "higher security level" in error


def test_whitelist_singleton(network_calls):
    assert network_calls == []
    assert get_command_whitelist() is get_command_whitelist()


# --------------------------------------------------------------------------- #
# 5. sudo_guard.py - detection + process termination
# --------------------------------------------------------------------------- #

SUDO_CASES = [
    ("[sudo] password for user:", True, "sudo-detect-prompt"),
    ("password:", True, "sudo-detect-password"),
    ("Enter passphrase for key '/home/user/.ssh/id_rsa':", True, "sudo-detect-passphrase"),
    ("sorry, try again", True, "sudo-detect-retry"),
    ("sudo: a password is required", True, "sudo-detect-required"),
    ("user@example.com:~$", False, "sudo-clean-shell"),
    ("Enter password for encryption:", False, "sudo-clean-encryption"),
    ("Connection refused", False, "sudo-clean-network"),
    ("", False, "sudo-clean-empty"),
]


@pytest.mark.parametrize(
    "stderr,expected,cid", SUDO_CASES, ids=[c[2] for c in SUDO_CASES]
)
def test_sudo_detect(stderr, expected, cid, network_calls):
    assert network_calls == []
    assert detect_sudo_prompt(stderr) is expected, cid


def test_handle_sudo_prompt_terminates(network_calls):
    process = MagicMock()
    process.wait.return_value = 0
    msg = handle_sudo_prompt(process)
    assert network_calls == []
    process.terminate.assert_called_once_with()
    process.wait.assert_called_once_with(timeout=5)
    process.kill.assert_not_called()
    assert "Interactive sudo prompt detected" in msg


def test_handle_sudo_prompt_kills_on_timeout(network_calls):
    process = MagicMock()
    process.wait.side_effect = subprocess.TimeoutExpired(cmd="tool", timeout=5)
    msg = handle_sudo_prompt(process)
    assert network_calls == []
    process.terminate.assert_called_once_with()
    process.kill.assert_called_once_with()
    assert "Interactive sudo prompt detected" in msg


# --------------------------------------------------------------------------- #
# 6. Canary secret: never in logs or exceptions; mask_command expectations
# --------------------------------------------------------------------------- #

CANARY = "CANARY7f3a9b2eSUPERSECRET"

MASK_CASES = [
    (f"docker run -e CTF_CANARY_SECRET={CANARY} image", "<set>", "mask-env-flag"),
    (f"tool --token={CANARY}", "<redacted>", "mask-token-equals"),
    (f"tool --password {CANARY}", "<redacted>", "mask-password-space"),
]


@pytest.mark.parametrize("cmd,marker,cid", MASK_CASES, ids=[c[2] for c in MASK_CASES])
def test_mask_command_hides_canary(cmd, marker, cid, network_calls):
    masked = mask_command(cmd)
    assert network_calls == []
    assert CANARY not in masked, cid
    assert marker in masked, cid


def test_canary_secret_absent_from_logs_and_exceptions(caplog, monkeypatch, network_calls):
    """Plant a fake secret in env + an allowed arg; run allowed and denied paths."""
    monkeypatch.setenv("CTF_CANARY_SECRET", CANARY)
    with caplog.at_level(logging.DEBUG):
        # Allowed path: canary sits in an accepted argument, no exception/log.
        ok, binary, args = sanitize_command("strings", ["-e", CANARY])
        assert (ok, binary, args) == (True, "strings", ["-e", CANARY])

        # Denied paths: canary stays in env, never echoed into a reason/message.
        for bad_binary, bad_args in [
            ("malicious_binary", []),
            ("nmap", ["10.10.10.10; id"]),
            ("nmap", ["--bogus-flag"]),
        ]:
            with pytest.raises(ValueError):
                sanitize_command(bad_binary, bad_args)

        assert is_target_allowed("evil.example.com.attacker.test", allowed_targets=["example.com"]) is False
        allowed, reason = check_connection_allowed("127.0.0.1", allow_private=False)
        assert allowed is False and CANARY not in reason
        assert detect_sudo_prompt("[sudo] password for user:") is True

    assert network_calls == []
    assert CANARY not in caplog.text
    for record in caplog.records:
        assert CANARY not in record.getMessage()
