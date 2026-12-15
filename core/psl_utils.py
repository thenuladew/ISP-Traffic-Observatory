"""Public Suffix List (PSL) domain parsing without runtime network fetches."""

from urllib.parse import urlparse

import tldextract

_OFFLINE_EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)

GENERIC_TLDS = {
    "com",
    "org",
    "net",
    "edu",
    "gov",
    "mil",
    "int",
    "info",
    "biz",
    "name",
    "pro",
    "xyz",
    "online",
    "site",
    "tech",
    "cloud",
    "dev",
    "app",
    "page",
    "blog",
    "shop",
    "store",
    "museum",
}

REPURPOSED_CCTLDS = {
    "io",
    "ai",
    "co",
    "tv",
    "me",
    "cc",
    "gg",
    "sh",
    "fm",
    "ly",
    "to",
    "nu",
    "ws",
}


def parse_psl_domain(host_or_url: str) -> tuple[str, str, str]:
    """Return (registered_domain, public_suffix, domain_registration_country).

    Generic TLDs (.com, .org, .edu, .net, etc.) and commercial repurposed ccTLDs
    (.io, .ai, .co, etc.) never imply a registration country.
    """
    raw = (host_or_url or "").strip()
    if "://" in raw:
        raw = urlparse(raw).hostname or raw
    raw = raw.split(":")[0].strip(".").lower()
    if not raw:
        return "", "", "UNKNOWN"

    ext = _OFFLINE_EXTRACTOR(raw)
    suffix = (ext.suffix or "").lower()
    registered = (ext.top_domain_under_public_suffix or raw).lower()
    if not suffix:
        return registered, "", "UNKNOWN"

    top_label = suffix.split(".")[-1]
    if top_label in GENERIC_TLDS:
        return registered, suffix, "GENERIC_TLD"
    if top_label in REPURPOSED_CCTLDS:
        return registered, suffix, "GENERIC_REPURPOSED_CCTLD"
    if len(top_label) == 2 and top_label.isalpha():
        country = "GB" if top_label == "uk" else top_label.upper()
        return registered, suffix, country
    return registered, suffix, "GENERIC_TLD"
