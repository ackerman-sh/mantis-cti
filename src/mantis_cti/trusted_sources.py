from mantis_cti.models import SourceRecord


TRUSTED_STARTER_SOURCES = [
    SourceRecord(
        id=None,
        url="https://community.torproject.org/onion-services/overview/",
        platform_type="surface_web",
        capture_method="trusted_seed",
        tags=("official", "tor", "docs"),
        description="Tor Project official onion services overview page.",
        trusted=True,
        enabled=True,
    ),
    SourceRecord(
        id=None,
        url="https://ahmia.fi/",
        platform_type="surface_web",
        capture_method="trusted_seed",
        tags=("official", "search", "surface"),
        description="Ahmia clearnet entry point for public .onion discovery.",
        trusted=True,
        enabled=True,
    ),
    SourceRecord(
        id=None,
        url="http://juhanurmihxlp77nkq76byazcldy2hlmovfu2epvl5ankdibsot4csyd.onion/",
        platform_type="dark_web",
        capture_method="trusted_seed",
        tags=("official", "search", "onion"),
        description="Ahmia official onion service.",
        trusted=True,
        enabled=True,
    ),
    SourceRecord(
        id=None,
        url="https://duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion/",
        platform_type="dark_web",
        capture_method="trusted_seed",
        tags=("official", "search", "onion"),
        description="DuckDuckGo official onion service referenced by Tor Project support.",
        trusted=True,
        enabled=True,
    ),
]
