"""Keeping a window on the site: the route check and Chromium's resolver rules."""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from signin_window.hosts import (
    allowed,
    host_matches,
    host_resolver_rules,
    normalize_origin,
    proxy_hosts,
    top_level,
)

SITE = ("example.com", "login.example.net")


def test_a_host_matches_itself_and_its_subdomains_only():
    assert host_matches("example.com", "example.com") and host_matches("WWW.Example.com.", "example.com")
    assert not host_matches("evilexample.com", "example.com") and not host_matches("example.com.evil", "example.com")
    assert not host_matches("example.com", "")


def test_only_https_on_the_sites_hosts_is_allowed():
    assert allowed("https://www.example.com/signin", SITE)
    assert allowed("https://login.example.net/", SITE)
    assert not allowed("http://www.example.com/", SITE)
    assert not allowed("https://example.net/", SITE)
    assert not allowed("https://user:pw@example.com/", SITE)
    assert not allowed("javascript:alert(1)", SITE) and not allowed("data:text/html,x", SITE)
    assert allowed("http://localhost:8080/", ("localhost",), schemes=("http", "https"))


def test_every_other_host_resolves_to_nothing_but_the_proxy():
    rules = host_resolver_rules(["Example.com", ".cdn.example.net", ""], proxies=["proxy.example"])
    assert rules == (
        "MAP * ~NOTFOUND, EXCLUDE example.com, EXCLUDE *.example.com, EXCLUDE cdn.example.net, "
        "EXCLUDE *.cdn.example.net, EXCLUDE proxy.example"
    )


def test_proxy_hosts_come_from_the_environment():
    env = {"HTTPS_PROXY": "http://proxy.example:3128", "http_proxy": "proxy.example:3128", "ALL_PROXY": ""}
    assert proxy_hosts(env) == ["proxy.example"]
    assert proxy_hosts({}) == []


class Request:
    def __init__(self, navigation: bool, parent: object = None, popup: bool = False) -> None:
        self.navigation, self.parent, self.popup = navigation, parent, popup

    def is_navigation_request(self) -> bool:
        return self.navigation

    @property
    def frame(self):
        if self.popup:  # what Playwright does for a popup's first navigation
            raise RuntimeError("Frame for this navigation request is not available")
        return SimpleNamespace(parent_frame=self.parent)


def test_top_level_is_a_page_document_including_a_popups_first_page():
    assert top_level(Request(navigation=True))
    assert top_level(Request(navigation=True, popup=True))
    assert not top_level(Request(navigation=True, parent=object()))  # a frame inside the page
    assert not top_level(Request(navigation=False))  # a script, image or fetch


@pytest.mark.parametrize(
    ("url", "expected"),
    [
        ("https://[::1]:8443/a", "https://[::1]:8443"),
        ("https://[::1]:443/a", "https://[::1]"),
        ("http://[::1]:80/a", "http://[::1]"),
        ("https://[2001:DB8::1]:8443/login", "https://[2001:db8::1]:8443"),
        ("https://EXAMPLE.COM:443/path", "https://example.com"),
        ("http://127.0.0.1:8080/a", "http://127.0.0.1:8080"),
        ("https://example.com:99999/a", ""),
        ("https://example.com:abc/a", ""),
        ("https://[::1/a", ""),
        ("https://user:pw@example.com/", ""),
        ("https://@example.com/", ""),
        ("https://example.com\t/a", ""),
        ("https://example.com\n/a", ""),
        (" https://example.com/a", ""),
        ("javascript:alert(1)", ""),
        ("ftp://example.com/", ""),
    ],
)
def test_normalize_origin_handles_ipv6_ports_and_invalid_urls(url: str, expected: str):
    assert normalize_origin(url) == expected


def test_proxy_hosts_rejects_injected_delimiters_and_control_chars():
    env = {
        "HTTPS_PROXY": "http://proxy.example, MAP * 127.0.0.1:3128",
        "https_proxy": "http://proxy.example\t:3128",
        "HTTP_PROXY": "http://proxy.example\n:3128",
        "http_proxy": "http://*.example.com:3128",
        "ALL_PROXY": "http://evil.example;EXCLUDE *:3128",
    }
    assert proxy_hosts(env) == []

    # Valid hostnames and IPv6 literals remain accepted.
    assert proxy_hosts({"HTTPS_PROXY": "http://[::1]:3128", "HTTP_PROXY": " proxy.example:3128 "}) == [
        "::1",
        "proxy.example",
    ]


@pytest.mark.parametrize(
    "bad_host",
    [
        "example.com, MAP * 127.0.0.1",
        "example.com, EXCLUDE evil.com",
        "example.com\t",
        "example.com\n",
        "example.com;evil.com",
        "example.com/path",
        "*.example.com",
        "*",
        "example com",
        "192.0.2.999",
        "256.0.0.1",
        "1.2.3.4.5",
        "127.1",
        "192.0.2.01",
        "12345",
    ],
)
def test_host_resolver_rules_rejects_crafted_hosts_and_proxies(bad_host: str):
    with pytest.raises(ValueError):
        host_resolver_rules([bad_host])
    with pytest.raises(ValueError):
        host_resolver_rules(["example.com"], proxies=[bad_host])


@pytest.mark.parametrize(
    "bad_ipv4",
    ["192.0.2.999", "256.0.0.1", "1.2.3.4.5", "127.1", "192.0.2.01", "12345"],
)
def test_proxy_hosts_rejects_malformed_dotted_numeric_ipv4(bad_ipv4: str):
    assert proxy_hosts({"HTTPS_PROXY": f"http://{bad_ipv4}:8080"}) == []
    assert proxy_hosts({"HTTPS_PROXY": bad_ipv4}) == []
