#!/usr/bin/env python3
"""
Comprehensive pytest test suite for blocklist_import.py.

Coverage:
1. Config.from_env() — env var loading, defaults, bool parsing
2. parse_ip_or_network() — valid IPs, CIDRs, private ranges, edge cases, IPv6
3. extract_ips_from_line() — comments, tabs, URLs, field extraction
4. Allowlist — exact IPs, CIDR containment, IPv4/IPv6, overlaps
5. is_private_or_reserved() — all private ranges including ::ffff:0:0/96
6. validate_enable_env_vars() — valid, invalid, unknown, typo suggestions
7. CrowdSecLAPI — mock HTTP responses for all methods
8. fetch_blocklist() — mock HTTP, streaming, error handling
9. Webhook formatting — Discord, Slack, generic payloads
10. AbuseIPDB API — mock responses, confidence filtering
11. Daemon mode signal handling
12. MetricsCollector (when prometheus_client available)
"""

from __future__ import annotations

from datetime import timedelta
import json as jsonlib
import tracemalloc
import ipaddress
import io
import logging
import os
import signal
import sys
import threading
import time
from typing import Optional
from unittest.mock import MagicMock, Mock, patch, PropertyMock
import pytest

# ---------------------------------------------------------------------------
# Import the module under test.  Some deps (requests, prometheus_client) are
# real packages but all *network* calls are mocked in every test.
# ---------------------------------------------------------------------------
import importlib

import blocklist_import as bi
from blocklist_import import (
    Allowlist,
    BlocklistSource,
    EnvValidationError,
    Config,
    CrowdSecLAPI,
    FetchResult,
    ImportStats,
    PRIVATE_NETWORKS,
    VALID_ENABLE_VARS,
    _format_discord_webhook,
    _format_generic_webhook,
    _format_slack_webhook,
    build_allowlist,
    extract_ips_from_line,
    fetch_blocklist,
    find_similar_vars,
    get_lapi_user_agent,
    get_runtime_os_metadata,
    is_private_or_reserved,
    parse_ip_or_network,
    read_secret_file,
    sanitize_error_message,
    validate_bool_value,
    validate_enable_env_vars,
    validate_lapi_tls_paths,
    get_abuseipdb_api_headers,
    get_abuseipdb_api_params,
    get_abuseipdb_api_can_import,
    parse_duration,
)


# ===========================================================================
# Helpers / fixtures
# ===========================================================================


@pytest.fixture()
def clean_env(monkeypatch):
    """Remove all ENABLE_* and CROWDSEC_* vars so tests start from a known state."""
    keys_to_remove = [k for k in os.environ if k.startswith(("ENABLE_", "CROWDSEC_",
                                                               "DECISION_", "BATCH_",
                                                               "FETCH_", "MAX_", "LOG_",
                                                               "DRY_", "TELEMETRY_",
                                                               "METRICS_", "INTERVAL",
                                                               "RUN_ON_START", "WEBHOOK_",
                                                               "ABUSEIPDB_", "ALLOWLIST",
                                                               "CUSTOM_", "PRESET",
                                                               "BLOCKLISTS_", "FAIL_ON_",
                                                               "SCENARIO_", "FEED_"))]
    for k in keys_to_remove:
        monkeypatch.delenv(k, raising=False)
    yield monkeypatch



def streaming_response(payload, status_code=200, chunk_size=None):
    """Mock a streamed /v1/decisions response.

    ``payload`` may be a Python object (JSON-encoded here), a str, or
    bytes. ``chunk_size`` splits the encoded body into fixed-size byte
    chunks so tests can exercise chunk-boundary parsing.
    """
    if isinstance(payload, (str, bytes)):
        body = payload.encode() if isinstance(payload, str) else payload
    else:
        body = jsonlib.dumps(payload).encode()
    if chunk_size:
        chunks = [body[i:i + chunk_size] for i in range(0, len(body), chunk_size)]
    else:
        chunks = [body] if body else []
    return Mock(
        status_code=status_code,
        iter_content=Mock(return_value=iter(chunks)),
    )


@pytest.fixture()
def logger():
    return logging.getLogger("test")


@pytest.fixture()
def dummy_source():
    return BlocklistSource(name="TestSource", url="http://example.com/list.txt",
                           enabled_key="enable_ipsum")


@pytest.fixture()
def dummy_abuse_ipdb_source():
    return BlocklistSource(name="TestSource", url="http://example.com/list.txt",
                           get_headers=get_abuseipdb_api_headers,
                           get_params=get_abuseipdb_api_params,
                           get_can_import=get_abuseipdb_api_can_import,
                           enabled_key="enable_abuse_ipdb")


@pytest.fixture()
def session_mock():
    return MagicMock()


@pytest.fixture()
def lapi(session_mock, logger):
    obj = CrowdSecLAPI(
        base_url="http://localhost:8080",
        api_key="testkey",
        machine_id="testmachine",
        machine_password="testpass",
        logger=logger,
    )
    obj.session = session_mock
    obj.bouncer_session = session_mock
    return obj


# ===========================================================================
# 1. Config.from_env()
# ===========================================================================


class TestConfigFromEnv:
    def test_defaults(self, clean_env, monkeypatch):
        """Config.from_env() returns correct defaults when no env vars are set.

        We also patch load_dotenv() so that any .env file present in the repo
        (e.g. the NAS production config) does not override the cleared env.
        """
        monkeypatch.delenv("CROWDSEC_LAPI_URL", raising=False)
        # Patch load_dotenv so the repo's .env file is not read during this test
        with patch("blocklist_import.load_dotenv", return_value=None):
            cfg = Config.from_env()
        assert cfg.lapi_url == "http://localhost:8080"
        assert cfg.lapi_key == ""
        assert cfg.decision_duration == "24h"
        assert cfg.decision_type == "ban"
        assert cfg.batch_size == 1000
        assert cfg.fetch_timeout == 60
        assert cfg.max_retries == 3
        assert cfg.log_level == "INFO"
        assert cfg.dry_run is False
        assert cfg.telemetry_enabled is True
        assert cfg.metrics_enabled is True
        assert cfg.interval == 0
        assert cfg.run_on_start is True
        assert cfg.heartbeat_interval == 60
        assert cfg.webhook_url == ""
        assert cfg.webhook_type == "generic"
        assert cfg.abuseipdb_min_confidence == 90
        assert cfg.abuseipdb_limit == 10000
        assert cfg.allowlist_github is False
        assert cfg.consolidate_alerts is False
        # All sources enabled by default
        assert cfg.enable_ipsum is True
        assert cfg.enable_spamhaus is True
        assert cfg.enable_blocklist_de is True

    def test_lapi_url_trailing_slash_stripped(self, clean_env):
        clean_env.setenv("CROWDSEC_LAPI_URL", "http://crowdsec:8080/")
        cfg = Config.from_env()
        assert cfg.lapi_url == "http://crowdsec:8080"

    def test_lapi_key_loaded(self, clean_env):
        clean_env.setenv("CROWDSEC_LAPI_KEY", "myapikey")
        cfg = Config.from_env()
        assert cfg.lapi_key == "myapikey"

    def test_lapi_tls_paths_loaded(self, clean_env):
        clean_env.setenv("CROWDSEC_LAPI_CA_CERT_PATH", "/certs/ca.pem")
        clean_env.setenv("CROWDSEC_LAPI_AGENT_CERT_PATH", "/certs/agent.pem")
        clean_env.setenv("CROWDSEC_LAPI_AGENT_KEY_PATH", "/certs/agent-key.pem")
        clean_env.setenv("CROWDSEC_LAPI_BOUNCER_CERT_PATH", "/certs/bouncer.pem")
        clean_env.setenv("CROWDSEC_LAPI_BOUNCER_KEY_PATH", "/certs/bouncer-key.pem")
        cfg = Config.from_env()
        assert cfg.lapi_ca_cert_path == "/certs/ca.pem"
        assert cfg.lapi_agent_cert_path == "/certs/agent.pem"
        assert cfg.lapi_agent_key_path == "/certs/agent-key.pem"
        assert cfg.lapi_bouncer_cert_path == "/certs/bouncer.pem"
        assert cfg.lapi_bouncer_key_path == "/certs/bouncer-key.pem"

    def test_machine_credentials(self, clean_env):
        clean_env.setenv("CROWDSEC_MACHINE_ID", "myid")
        clean_env.setenv("CROWDSEC_MACHINE_PASSWORD", "mysecret")
        cfg = Config.from_env()
        assert cfg.machine_id == "myid"
        assert cfg.machine_password == "mysecret"

    def test_bool_true_variants(self, clean_env):
        for val in ("true", "1", "yes", "on", "True", "YES", "ON"):
            clean_env.setenv("DRY_RUN", val)
            cfg = Config.from_env()
            assert cfg.dry_run is True, f"DRY_RUN={val!r} should be True"

    def test_bool_false_variants(self, clean_env):
        for val in ("false", "0", "no", "off", "False", "NO", "OFF"):
            clean_env.setenv("DRY_RUN", val)
            cfg = Config.from_env()
            assert cfg.dry_run is False, f"DRY_RUN={val!r} should be False"

    def test_blocklists_opt_in_disables_unset_sources(self, clean_env, monkeypatch):
        """Opt-in mode leaves all unset feeds disabled."""
        clean_env.setenv("BLOCKLISTS_OPT_IN", "true")
        with patch("blocklist_import.load_dotenv", return_value=None):
            cfg = Config.from_env()
        assert cfg.enable_ipsum is False
        assert cfg.enable_spamhaus is False
        assert cfg.enable_firehol is False
        assert cfg.enable_firehol_level1 is False
        assert cfg.enable_sentinel is False
        assert cfg.enable_netapi is False

    def test_blocklists_opt_in_explicit_enable_wins(self, clean_env, monkeypatch):
        """A reviewed feed can be enabled explicitly in opt-in mode."""
        clean_env.setenv("BLOCKLISTS_OPT_IN", "true")
        clean_env.setenv("ENABLE_GREENSNOW", "true")
        clean_env.setenv("ENABLE_NETAPI", "true")
        with patch("blocklist_import.load_dotenv", return_value=None):
            cfg = Config.from_env()
        assert cfg.enable_greensnow is True
        assert cfg.enable_netapi is True
        assert cfg.enable_ipsum is False

    def test_blocklists_opt_in_default_is_backward_compatible(self, clean_env, monkeypatch):
        """Unset opt-in mode preserves the historical default-on posture."""
        with patch("blocklist_import.load_dotenv", return_value=None):
            cfg = Config.from_env()
        assert cfg.enable_ipsum is True
        assert cfg.enable_spamhaus is True

    def test_enable_source_disabled(self, clean_env):
        clean_env.setenv("ENABLE_IPSUM", "false")
        cfg = Config.from_env()
        assert cfg.enable_ipsum is False

    def test_enable_abuse_ipdb_maps_to_enable_abuse_ipdb(self, clean_env):
        """ENABLE_ABUSE_IPDB env var maps to enable_abuse_ipdb field."""
        clean_env.setenv("ENABLE_ABUSE_IPDB", "false")
        cfg = Config.from_env()
        assert cfg.enable_abuse_ipdb is False

    def test_batch_size(self, clean_env):
        clean_env.setenv("BATCH_SIZE", "500")
        cfg = Config.from_env()
        assert cfg.batch_size == 500

    def test_allowlist_csv(self, clean_env):
        clean_env.setenv("ALLOWLIST", "1.2.3.4, 10.0.0.0/8, 5.6.7.8")
        cfg = Config.from_env()
        assert "1.2.3.4" in cfg.allow_list
        assert "10.0.0.0/8" in cfg.allow_list
        assert "5.6.7.8" in cfg.allow_list

    def test_allowlist_empty(self, clean_env):
        cfg = Config.from_env()
        assert cfg.allow_list == []

    def test_interval(self, clean_env):
        clean_env.setenv("INTERVAL", "3600")
        cfg = Config.from_env()
        assert cfg.interval == 3600

    def test_heartbeat_interval(self, clean_env):
        clean_env.setenv("CROWDSEC_HEARTBEAT_INTERVAL", "0")
        cfg = Config.from_env()
        assert cfg.heartbeat_interval == 0

    def test_webhook_type_lowercased(self, clean_env):
        clean_env.setenv("WEBHOOK_TYPE", "Discord")
        cfg = Config.from_env()
        assert cfg.webhook_type == "discord"

    def test_log_level_uppercased(self, clean_env):
        clean_env.setenv("LOG_LEVEL", "debug")
        cfg = Config.from_env()
        assert cfg.log_level == "DEBUG"

    def test_custom_blocklists(self, clean_env):
        clean_env.setenv("CUSTOM_BLOCKLISTS", "http://a.com/list.txt, http://b.com/list.txt")
        cfg = Config.from_env()
        assert "http://a.com/list.txt" in cfg.custom_block_lists
        assert "http://b.com/list.txt" in cfg.custom_block_lists

    def test_consolidate_alerts(self, clean_env):
        clean_env.setenv("CONSOLIDATE_ALERTS", "true")
        cfg = Config.from_env()
        assert cfg.consolidate_alerts is True

    def test_consolidate_alerts_default_false(self, clean_env, monkeypatch):
        with patch("blocklist_import.load_dotenv", return_value=None):
            cfg = Config.from_env()
        assert cfg.consolidate_alerts is False

    def test_firehol_granular_levels_default_to_master(self, clean_env, monkeypatch):
        """All three Firehol levels follow the master ENABLE_FIREHOL when unset."""
        with patch("blocklist_import.load_dotenv", return_value=None):
            cfg = Config.from_env()
        assert cfg.enable_firehol is True
        assert cfg.enable_firehol_level1 is True
        assert cfg.enable_firehol_level2 is True
        assert cfg.enable_firehol_level3 is True

    def test_firehol_granular_level_override(self, clean_env, monkeypatch):
        """A per-level flag overrides the master switch for that level only."""
        clean_env.setenv("ENABLE_FIREHOL", "false")
        clean_env.setenv("ENABLE_FIREHOL_LEVEL1", "true")
        clean_env.setenv("ENABLE_FIREHOL_LEVEL3", "false")
        with patch("blocklist_import.load_dotenv", return_value=None):
            cfg = Config.from_env()
        assert cfg.enable_firehol is False
        assert cfg.enable_firehol_level1 is True   # explicit override on
        assert cfg.enable_firehol_level2 is False  # falls back to master off
        assert cfg.enable_firehol_level3 is False  # explicit override off

    def test_firehol_master_off_disables_all_when_no_overrides(self, clean_env, monkeypatch):
        clean_env.setenv("ENABLE_FIREHOL", "false")
        with patch("blocklist_import.load_dotenv", return_value=None):
            cfg = Config.from_env()
        assert cfg.enable_firehol_level1 is False
        assert cfg.enable_firehol_level2 is False
        assert cfg.enable_firehol_level3 is False

    def test_abuseipdb_settings(self, clean_env):
        clean_env.setenv("ABUSEIPDB_API_KEY", "abc123")
        clean_env.setenv("ABUSEIPDB_MIN_CONFIDENCE", "75")
        clean_env.setenv("ABUSEIPDB_LIMIT", "5000")
        cfg = Config.from_env()
        assert cfg.abuseipdb_api_key == "abc123"
        assert cfg.abuseipdb_min_confidence == 75
        assert cfg.abuseipdb_limit == 5000


# ===========================================================================
# 2. parse_ip_or_network()
# ===========================================================================


class TestParseIpOrNetwork:
    # --- Valid public IPs ---
    def test_valid_ipv4(self):
        ip, err = parse_ip_or_network("1.2.3.4")
        assert ip == "1.2.3.4"
        assert err is None

    def test_valid_ipv6_public(self):
        ip, err = parse_ip_or_network("2001:db8::1")
        # 2001:db8::/32 is documentation range — not in PRIVATE_NETWORKS so allowed
        assert err is None

    def test_valid_cidr_v4(self):
        ip, err = parse_ip_or_network("203.0.113.0/24")
        assert ip == "203.0.113.0/24"
        assert err is None

    def test_valid_cidr_normalises_host_bits(self):
        ip, err = parse_ip_or_network("192.0.2.5/24")
        assert ip == "192.0.2.0/24"
        assert err is None

    # --- Private / reserved ranges (all should return (None, None)) ---
    def test_private_10(self):
        ip, err = parse_ip_or_network("10.1.2.3")
        assert ip is None
        assert err is None

    def test_private_172_16(self):
        ip, err = parse_ip_or_network("172.16.0.1")
        assert ip is None

    def test_private_192_168(self):
        ip, err = parse_ip_or_network("192.168.0.1")
        assert ip is None

    def test_loopback(self):
        ip, err = parse_ip_or_network("127.0.0.1")
        assert ip is None

    def test_ipv6_loopback(self):
        ip, err = parse_ip_or_network("::1")
        assert ip is None

    def test_ipv6_link_local(self):
        ip, err = parse_ip_or_network("fe80::1")
        assert ip is None

    def test_multicast_v4(self):
        ip, err = parse_ip_or_network("224.0.0.1")
        assert ip is None

    def test_cgnat(self):
        ip, err = parse_ip_or_network("100.64.0.1")
        assert ip is None

    def test_link_local_v4(self):
        ip, err = parse_ip_or_network("169.254.1.1")
        assert ip is None

    def test_cidr_overlapping_private(self):
        ip, err = parse_ip_or_network("10.0.0.0/8")
        assert ip is None

    # --- Well-known excluded IPs ---
    def test_cloudflare_dns(self):
        ip, err = parse_ip_or_network("1.1.1.1")
        assert ip is None

    def test_google_dns(self):
        ip, err = parse_ip_or_network("8.8.8.8")
        assert ip is None

    def test_quad9(self):
        ip, err = parse_ip_or_network("9.9.9.9")
        assert ip is None

    # --- URL extraction ---
    def test_http_url_extracts_ip(self):
        ip, err = parse_ip_or_network("http://177.70.102.228:8070/TmpFTP/file.zip")
        assert ip == "177.70.102.228"
        assert err is None

    def test_https_url_extracts_ip(self):
        ip, err = parse_ip_or_network("https://203.0.113.99/path")
        assert ip == "203.0.113.99"
        assert err is None

    # --- Maltrail typo (leading 'C') ---
    def test_maltrail_typo_c_prefix(self):
        ip, err = parse_ip_or_network("C91.196.152.28")
        # 91.196.152.28 is public; typo prefix stripped
        assert ip == "91.196.152.28"
        assert err is None

    # --- Invalid inputs ---
    def test_invalid_string_returns_error(self):
        ip, err = parse_ip_or_network("not-an-ip")
        assert ip is None
        assert err == "not-an-ip"

    def test_empty_string(self):
        ip, err = parse_ip_or_network("")
        assert ip is None
        assert err is None

    def test_whitespace_only(self):
        ip, err = parse_ip_or_network("   ")
        assert ip is None
        assert err is None

    def test_invalid_cidr(self):
        ip, err = parse_ip_or_network("999.999.999.999/24")
        assert ip is None
        assert err is not None

    def test_ipv6_mapped_ipv4_excluded(self):
        # ::ffff:0:0/96 is in PRIVATE_NETWORKS
        ip, err = parse_ip_or_network("::ffff:192.168.1.1")
        # Represented as ::ffff:c0a8:101 — must be filtered
        assert ip is None


# ===========================================================================
# 3. extract_ips_from_line()
# ===========================================================================


class TestExtractIpsFromLine:
    @pytest.fixture()
    def src(self):
        return BlocklistSource("T", "http://x.com", "enable_ipsum", comment_char="#")

    def test_plain_ip(self, src):
        errors = {}
        ips = list(extract_ips_from_line("1.2.3.4", errors, src))
        assert "1.2.3.4" in ips

    def test_comment_line_skipped(self, src):
        errors = {}
        ips = list(extract_ips_from_line("# This is a comment", errors, src))
        assert ips == []

    def test_empty_line_skipped(self, src):
        errors = {}
        ips = list(extract_ips_from_line("", errors, src))
        assert ips == []

    def test_inline_comment_stripped(self, src):
        errors = {}
        ips = list(extract_ips_from_line("1.2.3.4 # bad actor", errors, src))
        assert "1.2.3.4" in ips

    def test_tab_separated(self, src):
        errors = {}
        ips = list(extract_ips_from_line("1.2.3.4\tsome-country\textra", errors, src))
        assert "1.2.3.4" in ips

    def test_comma_separated(self, src):
        errors = {}
        ips = list(extract_ips_from_line("1.2.3.4,5.6.7.8", errors, src))
        assert "1.2.3.4" in ips
        assert "5.6.7.8" in ips

    def test_url_extraction(self, src):
        errors = {}
        ips = list(extract_ips_from_line("http://177.70.102.228:8070/file.zip", errors, src))
        assert "177.70.102.228" in ips

    def test_private_ip_not_yielded(self, src):
        errors = {}
        ips = list(extract_ips_from_line("192.168.1.1", errors, src))
        assert ips == []

    def test_invalid_token_recorded_in_errors(self, src):
        errors = {}
        list(extract_ips_from_line("not-an-ip 1.2.3.4", errors, src))
        assert "not-an-ip" in errors

    def test_error_counter_increments(self, src):
        errors = {}
        list(extract_ips_from_line("bad", errors, src))
        list(extract_ips_from_line("bad", errors, src))
        assert errors.get("bad", 0) == 2

    def test_extract_field_zero(self):
        """extract_field=0 picks first space-separated field."""
        src = BlocklistSource("T", "http://x.com", "enable_ipsum",
                              comment_char="#", extract_field=0)
        errors = {}
        # DShield format: "1.2.3.4   count  attacks"
        ips = list(extract_ips_from_line("1.2.3.4   10   100", errors, src))
        assert "1.2.3.4" in ips

    def test_extract_field_respects_index(self):
        """extract_field=1 picks second space-separated field."""
        src = BlocklistSource("T", "http://x.com", "enable_ipsum",
                              comment_char="#", extract_field=1)
        errors = {}
        ips = list(extract_ips_from_line("skip 1.2.3.4 extra", errors, src))
        assert "1.2.3.4" in ips

    def test_semicolon_comment_char(self):
        """Spamhaus uses semicolons for comments."""
        src = BlocklistSource("T", "http://x.com", "enable_ipsum",
                              comment_char=";", extract_field=0)
        errors = {}
        # Spamhaus format: "1.2.3.0/24 ; SBL012345"
        ips = list(extract_ips_from_line("1.2.3.0/24 ; SBL012345", errors, src))
        assert "1.2.3.0/24" in ips

    def test_multiple_valid_ips_on_line(self, src):
        errors = {}
        ips = list(extract_ips_from_line("1.2.3.4 5.6.7.8 9.10.11.12", errors, src))
        assert set(ips) == {"1.2.3.4", "5.6.7.8", "9.10.11.12"}

    def test_cidr_extracted(self, src):
        errors = {}
        ips = list(extract_ips_from_line("203.0.113.0/24", errors, src))
        assert "203.0.113.0/24" in ips


class TestDShieldFeeds:
    """Issue #135: DShield range rows and tab-delimited top attackers.

    Fixture rows are shaped like the live feeds: block.txt has a long
    '#' header followed by tab-delimited start/end/netmask/attacks/
    name/country/contact rows (the name column may contain spaces or
    be '-'), and top10-2.txt has no header, just IP<TAB>hostname rows.
    """

    @pytest.fixture()
    def dshield(self):
        return next(s for s in bi.BLOCKLIST_SOURCES if s.name == "DShield")

    @pytest.fixture()
    def top_attackers(self):
        return next(s for s in bi.BLOCKLIST_SOURCES
                    if s.name == "DShield Top Attackers")

    def test_builtin_source_definitions(self, dshield, top_attackers):
        assert dshield.range_fields == (0, 1, 2)
        assert dshield.range_prefix == 24
        assert dshield.extract_field is None
        assert top_attackers.extract_field == 0
        assert top_attackers.field_separator == "\t"

    def test_block_txt_sample(self, dshield):
        lines = [
            "#",
            "#   DShield.org Recommended Block List",
            "#    Columns (tab delimited):",
            "#    (1) start of netblock",
            "",
            "66.132.159.0\t66.132.159.255\t24\t351\t-\t-\t-",
            "156.225.1.0\t156.225.1.255\t24\t331\t"
            "OCTL-AS-AP OceanBlue Cloud Technology Limited\tHK\t"
            "sam.yang@oceanbluecloud.com",
            "200.138.46.0\t200.138.46.255\t24\t315\tV tal\tBR\t"
            "ld-numeracaoip@oi.net.br",
        ]
        errors = {}
        ips = []
        for line in lines:
            ips.extend(extract_ips_from_line(line, errors, dshield))
        assert ips == ["66.132.159.0/24", "156.225.1.0/24",
                       "200.138.46.0/24"]
        assert errors == {}

    def test_top_attackers_sample(self, top_attackers):
        lines = [
            "23.94.68.19\t23-94-68-19-host.colocrossing.com.",
            "79.124.62.230\thosting-by.4cloud.mobi.",
            "204.76.203.212\thosted-by.pfcloud.io.",
        ]
        errors = {}
        ips = []
        for line in lines:
            ips.extend(extract_ips_from_line(line, errors, top_attackers))
        assert ips == ["23.94.68.19", "79.124.62.230", "204.76.203.212"]
        assert errors == {}

    def test_comments_and_blanks_are_not_errors(self, dshield,
                                                top_attackers):
        plain = BlocklistSource("T", "http://x.com", "enable_ipsum",
                                comment_char="#")
        for src in (plain, dshield, top_attackers):
            errors = {}
            for line in ("# comment", "#", "", "   "):
                assert list(extract_ips_from_line(line, errors, src)) == []
            assert errors == {}

    @pytest.mark.parametrize("line", [
        "203.0.113.0\t203.0.113.127\t25\t10\tEXAMPLE\tUS\tabuse@example.com",
        "1.2.2.0\t1.2.3.255\t23\t10\tEXAMPLE\tUS\tabuse@example.com",
        "0.0.0.0\t255.255.255.255\t0\t10\tEXAMPLE\tUS\tabuse@example.com",
        "2606:4700::\t2606:4700::ff\t120\t10\tEXAMPLE\tUS\ta@example.com",
    ])
    def test_builtin_block_feed_accepts_only_ipv4_24(self, dshield, line):
        errors = {}
        assert list(extract_ips_from_line(line, errors, dshield)) == []
        assert sum(errors.values()) == 1

    def test_range_row_whitespace_separated(self, dshield):
        errors = {}
        ips = list(extract_ips_from_line(
            "156.225.1.0 156.225.1.255 24 331 EXAMPLE HK abuse@example.com",
            errors, dshield))
        assert ips == ["156.225.1.0/24"]
        assert errors == {}

    @pytest.mark.parametrize("line", [
        # end does not match start/prefix
        "156.225.1.0\t156.225.1.254\t24\t331\tEXAMPLE\tHK\tabuse@example.com",
        # start is not the network address for the prefix
        "156.225.1.1\t156.225.1.255\t24\t331\tEXAMPLE\tHK\tabuse@example.com",
        # prefix out of range / not an integer
        "156.225.1.0\t156.225.1.255\t33\t331\tEXAMPLE\tHK\tabuse@example.com",
        "156.225.1.0\t156.225.1.255\t255.255.255.0\t331\tEXAMPLE\tHK\tx@y.z",
        # missing columns
        "156.225.1.0\t156.225.1.255",
        "156.225.1.0",
        # unparseable start/end
        "not-an-ip\t156.225.1.255\t24\t331\tEXAMPLE\tHK\tabuse@example.com",
        "156.225.1.0\tnot-an-ip\t24\t331\tEXAMPLE\tHK\tabuse@example.com",
    ])
    def test_malformed_range_row_is_one_error_no_fallback(self, dshield,
                                                          line):
        errors = {}
        ips = list(extract_ips_from_line(line, errors, dshield))
        # Fail closed: nothing imported, start/end not kept as singles.
        assert ips == []
        assert sum(errors.values()) == 1

    def test_private_range_filtered_without_error(self, dshield):
        errors = {}
        ips = list(extract_ips_from_line(
            "192.168.1.0\t192.168.1.255\t24\t10\tEXAMPLE\tUS\tabuse@example.com",
            errors, dshield))
        assert ips == []
        assert errors == {}

    def test_malformed_data_token_still_counts_as_error(self):
        src = BlocklistSource("T", "http://x.com", "enable_ipsum",
                              comment_char="#", extract_field=0,
                              field_separator="\t")
        errors = {}
        ips = list(extract_ips_from_line("not-an-ip\thost.example.com.",
                                         errors, src))
        assert ips == []
        assert errors == {"not-an-ip": 1}


# ===========================================================================
# 4. Allowlist
# ===========================================================================


class TestAllowlist:
    def test_exact_ip_match(self):
        al = Allowlist()
        al.add_entry("1.2.3.4")
        assert al.contains("1.2.3.4") is True

    def test_exact_ip_not_in_list(self):
        al = Allowlist()
        al.add_entry("1.2.3.4")
        assert al.contains("5.6.7.8") is False

    def test_cidr_containment_ipv4(self):
        al = Allowlist()
        al.add_entry("140.82.112.0/20")
        # 140.82.112.1 is inside that range
        assert al.contains("140.82.112.1") is True

    def test_cidr_containment_miss(self):
        al = Allowlist()
        al.add_entry("140.82.112.0/20")
        assert al.contains("1.2.3.4") is False

    def test_cidr_overlap_check(self):
        """A CIDR from a blocklist overlapping an allowlisted network is filtered."""
        al = Allowlist()
        al.add_entry("140.82.112.0/20")
        # /24 sub-block of the allowed /20 — should be filtered
        assert al.contains("140.82.112.0/24") is True

    def test_ipv6_exact(self):
        al = Allowlist()
        al.add_entry("2001:db8::1")
        assert al.contains("2001:db8::1") is True

    def test_ipv6_cidr_containment(self):
        al = Allowlist()
        al.add_entry("2001:db8::/32")
        assert al.contains("2001:db8::cafe") is True

    def test_add_entries_bulk(self):
        al = Allowlist()
        al.add_entries(["1.2.3.4", "5.6.7.8", "203.0.113.0/24"])
        assert al.contains("1.2.3.4") is True
        assert al.contains("5.6.7.8") is True
        assert al.contains("203.0.113.1") is True

    def test_invalid_entry_logged_not_raised(self):
        """Invalid entries emit a warning but do not raise."""
        al = Allowlist()
        al.add_entry("not-an-ip")  # should not raise
        assert al.entry_count == 0

    def test_empty_entry_ignored(self):
        al = Allowlist()
        al.add_entry("")
        assert al.entry_count == 0

    def test_entry_count_accurate(self):
        al = Allowlist()
        al.add_entry("1.2.3.4")
        al.add_entry("10.0.0.0/8")
        al.add_entry("2001:db8::/32")
        assert al.entry_count == 3

    def test_fetch_github_ranges_success(self):
        """fetch_github_ranges populates allowlist from mocked API."""
        al = Allowlist()
        mock_resp = Mock()
        mock_resp.raise_for_status = Mock()
        mock_resp.json.return_value = {
            "web": ["140.82.112.0/20", "185.199.108.0/22"],
            "git": ["192.30.252.0/22"],
            "api": [],
            "hooks": [],
            "actions": [],
        }
        session = Mock()
        session.get.return_value = mock_resp
        count = al.fetch_github_ranges(session=session)
        assert count == 3
        assert al.contains("140.82.112.1") is True

    def test_fetch_github_ranges_fallback(self):
        """On failure, fallback ranges are used."""
        al = Allowlist()
        session = Mock()
        session.get.side_effect = Exception("network error")
        count = al.fetch_github_ranges(session=session)
        # Fallback has 4 ranges defined in GITHUB_FALLBACK_RANGES
        assert count >= 1
        assert al.entry_count > 0

    def test_build_allowlist_with_config(self):
        cfg = Config()
        cfg.allow_list = ["1.2.3.4", "203.0.113.0/24"]
        cfg.allowlist_github = False
        al = build_allowlist(cfg)
        assert al.contains("1.2.3.4") is True
        assert al.contains("203.0.113.1") is True

    def test_build_allowlist_github_enabled(self):
        cfg = Config()
        cfg.allow_list = []
        cfg.allowlist_github = True
        session = Mock()
        mock_resp = Mock()
        mock_resp.raise_for_status = Mock()
        mock_resp.json.return_value = {"web": ["140.82.112.0/20"], "git": [], "api": [],
                                       "hooks": [], "actions": []}
        session.get.return_value = mock_resp
        al = build_allowlist(cfg, session=session)
        assert al.contains("140.82.112.1") is True


# ===========================================================================
# 5. is_private_or_reserved()
# ===========================================================================


class TestAllowlistCidrSubtraction:
    """Allowlisted addresses are subtracted from blocklisted CIDRs (#149)."""

    @staticmethod
    def _size(cidrs):
        return sum(ipaddress.ip_network(c).num_addresses for c in cidrs)

    @staticmethod
    def _make_allowlist(*entries):
        al = Allowlist()
        al.add_entries(list(entries))
        return al

    @pytest.mark.parametrize("entry", ["192.0.2.42", "192.0.2.42/32"])
    def test_ipv4_host_splits_network(self, entry):
        remaining = self._make_allowlist(entry).exclude("192.0.2.0/24")
        assert remaining == [
            "192.0.2.0/27", "192.0.2.32/29", "192.0.2.40/31", "192.0.2.43/32",
            "192.0.2.44/30", "192.0.2.48/28", "192.0.2.64/26", "192.0.2.128/25",
        ]
        assert self._size(remaining) == 255
        assert not any(
            ipaddress.ip_address("192.0.2.42") in ipaddress.ip_network(c) for c in remaining
        )

    @pytest.mark.parametrize("entry", ["2001:db8::1", "2001:db8::1/128", "2001:DB8::1"])
    def test_ipv6_host_splits_network_without_enumeration(self, entry):
        # A /32 holds 2**96 addresses: enumerating them would never finish.
        remaining = self._make_allowlist(entry).exclude("2001:db8::/32")
        assert len(remaining) == 96
        assert self._size(remaining) == 2 ** 96 - 1
        assert remaining == self._make_allowlist("2001:db8::1/128").exclude("2001:db8::/32")

    def test_bare_ip_and_host_prefix_identical(self):
        cidrs = ["192.0.2.0/24", "192.0.2.42", "198.51.100.0/24", "2001:db8::/48", "2001:db8::1"]
        bare = self._make_allowlist("192.0.2.42", "2001:db8::1")
        prefixed = self._make_allowlist("192.0.2.42/32", "2001:db8::1/128")
        for cidr in cidrs:
            assert bare.exclude(cidr) == prefixed.exclude(cidr)
            assert bare.contains(cidr) == prefixed.contains(cidr)

    def test_partial_network_overlap(self):
        remaining = self._make_allowlist("192.0.2.128/25").exclude("192.0.2.0/24")
        assert remaining == ["192.0.2.0/25"]

    @pytest.mark.parametrize("cidr", ["192.0.2.0/24", "192.0.2.64/26", "2001:db8:1::/48"])
    def test_fully_allowlisted_network_skipped(self, cidr):
        al = self._make_allowlist("192.0.2.0/23", "2001:db8::/32")
        assert al.exclude(cidr) == []
        assert al.contains(cidr) is True

    @pytest.mark.parametrize("cidr", ["198.51.100.0/24", "198.51.100.7", "2001:db9::/32"])
    def test_non_overlapping_unchanged(self, cidr):
        al = self._make_allowlist("192.0.2.42", "192.0.2.0/25", "2001:db8::/32")
        assert al.exclude(cidr) == [cidr]
        assert al.contains(cidr) is False

    def test_multiple_and_overlapping_entries(self):
        al = self._make_allowlist(
            "192.0.2.0/26", "192.0.2.10", "192.0.2.32/27", "192.0.2.200", "192.0.2.201/32",
        )
        remaining = al.exclude("192.0.2.0/24")
        assert remaining == [
            "192.0.2.64/26", "192.0.2.128/26", "192.0.2.192/29", "192.0.2.202/31",
            "192.0.2.204/30", "192.0.2.208/28", "192.0.2.224/27",
        ]
        assert self._size(remaining) == 256 - 64 - 2

    def test_contains_partial_overlap_is_false(self):
        al = self._make_allowlist("192.0.2.42/32")
        assert al.contains("192.0.2.0/24") is False
        assert al.contains("192.0.2.42") is True

    def test_individual_ip_inside_blocklisted_ip_unchanged(self):
        al = self._make_allowlist("192.0.2.0/24")
        assert al.exclude("192.0.2.1") == []
        assert al.exclude("192.0.3.1") == ["192.0.3.1"]

    def _fetch(self, lines, allowlist, expiring=(), non_expiring=()):
        resp = Mock()
        resp.status_code = 200
        resp.raise_for_status = Mock()
        resp.iter_lines.return_value = [line.encode("utf-8") for line in lines]
        session = MagicMock()
        session.get.return_value = resp
        source = BlocklistSource(name="TestSource", url="http://example.com/list.txt",
                                 enabled_key="enable_ipsum")
        return fetch_blocklist(session, source, Config(), set(), list(non_expiring),
                               list(expiring), allowlist, ImportStats(),
                               logging.getLogger("test"))

    @pytest.mark.parametrize("entry", ["192.0.2.42", "192.0.2.42/32"])
    def test_fetch_splits_new_decisions(self, entry):
        new_ips, refresh_ips, result = self._fetch(
            ["192.0.2.0/24", "198.51.100.0/24"], self._make_allowlist(entry),
        )
        assert refresh_ips == []
        assert len(new_ips) == 9
        assert "198.51.100.0/24" in new_ips
        assert self._size(new_ips) == 255 + 256
        assert result.new_unique_ip_count == 9
        assert result.entry_count == 2

    def test_fetch_splits_refreshed_decisions(self):
        al = self._make_allowlist("192.0.2.128/25")
        new_ips, refresh_ips, _ = self._fetch(
            ["192.0.2.0/24", "198.51.100.0/24"], al,
            expiring=["192.0.2.0/25", "198.51.100.0/24"],
        )
        assert new_ips == []
        assert refresh_ips == ["192.0.2.0/25", "198.51.100.0/24"]

    def test_fetch_split_parts_deduplicated_against_existing(self):
        al = self._make_allowlist("192.0.2.128/25")
        new_ips, refresh_ips, result = self._fetch(
            ["192.0.2.0/24"], al, non_expiring=["192.0.2.0/25"],
        )
        assert new_ips == refresh_ips == []
        assert result.new_unique_ip_count == 0

    def test_fetch_fully_allowlisted_network_dropped(self):
        new_ips, refresh_ips, _ = self._fetch(
            ["192.0.2.0/25", "192.0.2.42", "198.51.100.1"], self._make_allowlist("192.0.2.0/24"),
            expiring=["192.0.2.0/25"],
        )
        assert new_ips == ["198.51.100.1"]
        assert refresh_ips == []

    def test_max_decisions_counts_split_networks(self, monkeypatch):
        cfg = Config()
        cfg.machine_id = "testmachine"
        cfg.machine_password = "testpass"
        cfg.dry_run = False
        cfg.telemetry_enabled = False
        cfg.metrics_enabled = False
        cfg.heartbeat_interval = 0
        cfg.allow_list = ["192.0.2.42"]
        cfg.allowlist_github = False
        cfg.max_decisions = 5
        session = MagicMock()
        session.get.return_value.status_code = 200
        session.get.return_value.iter_lines.return_value = [b"192.0.2.0/24", b"198.51.100.1"]
        lapi = MagicMock()
        lapi.health_check.return_value = True
        lapi.can_write.return_value = True
        lapi.get_existing_ips.return_value = []
        lapi.add_decisions.side_effect = lambda ips, **kw: (len(ips), 0)
        source = BlocklistSource(name="TestSource", url="http://example.com/list.txt",
                                 enabled_key="enable_ipsum")
        monkeypatch.setattr(bi, "BLOCKLIST_SOURCES", [source])
        monkeypatch.setattr(bi, "create_http_session", lambda *a, **kw: session)
        monkeypatch.setattr(bi, "create_lapi_client_from_config", lambda *a, **kw: lapi)
        monkeypatch.setattr(bi, "get_metrics", lambda *a, **kw: None)
        monkeypatch.setattr(bi, "send_telemetry", lambda *a, **kw: None)
        monkeypatch.setattr(bi, "send_webhook", lambda *a, **kw: None)
        stats = bi.run_import(cfg, logging.getLogger("test_allowlist_split_budget"))
        imported = [ip for c in lapi.add_decisions.call_args_list for ip in c.kwargs["ips"]]
        assert imported == ["192.0.2.0/27", "192.0.2.32/29", "192.0.2.40/31",
                            "192.0.2.43/32", "192.0.2.44/30"]
        assert stats.new_ips == 5


class TestCrowdSecAllowlists:
    """CrowdSec's own allowlists are read from LAPI and applied (#150)."""

    @staticmethod
    def _client(status, body=None, error=None):
        lapi = bi.CrowdSecLAPI("http://lapi", "", "m", "p", logging.getLogger("test"))
        lapi._get_machine_headers = lambda: {"Authorization": "Bearer x"}
        response = Mock(status_code=status, text="")
        response.json.return_value = body
        lapi.session = MagicMock()
        lapi.session.get.return_value = response
        lapi.session.get.side_effect = error
        return lapi

    def test_entries_from_every_list(self):
        lapi = self._client(200, [
            {"name": "a", "items": [{"value": "192.0.2.1"}, {"value": "2001:db8::/32"}]},
            {"name": "b", "items": [{"value": "198.51.100.0/24"}]},
            {"name": "empty"},
        ])
        assert lapi.get_allowlist_entries() == ["192.0.2.1", "2001:db8::/32", "198.51.100.0/24"]
        assert lapi.session.get.call_args.kwargs["params"] == {"with_content": "true"}

    def test_old_crowdsec_has_no_entries(self):
        assert self._client(404).get_allowlist_entries() == []

    @pytest.mark.parametrize("status,body", [(403, None), (500, None), (200, {"message": "x"})])
    def test_failure_is_not_an_empty_list(self, status, body):
        assert self._client(status, body).get_allowlist_entries() is None

    def test_connection_error(self):
        lapi = self._client(200, error=bi.requests.ConnectionError("down"))
        assert lapi.get_allowlist_entries() is None

    def _run(self, monkeypatch, entries, enabled=True):
        cfg = Config()
        cfg.machine_id, cfg.machine_password, cfg.dry_run = "m", "p", False
        cfg.telemetry_enabled = cfg.metrics_enabled = False
        cfg.heartbeat_interval = 0
        cfg.allowlist_crowdsec = enabled
        session = MagicMock()
        session.get.return_value.status_code = 200
        session.get.return_value.iter_lines.return_value = [b"198.51.100.1", b"198.51.100.2"]
        lapi = MagicMock()
        lapi.health_check.return_value = True
        lapi.can_write.return_value = True
        lapi.get_existing_ips.return_value = []
        lapi.get_allowlist_entries.return_value = entries
        lapi.add_decisions.side_effect = lambda ips, **kw: (len(ips), 0)
        source = BlocklistSource(name="TestSource", url="http://example.com/list.txt",
                                 enabled_key="enable_ipsum")
        monkeypatch.setattr(bi, "BLOCKLIST_SOURCES", [source])
        monkeypatch.setattr(bi, "create_http_session", lambda *a, **kw: session)
        monkeypatch.setattr(bi, "create_lapi_client_from_config", lambda *a, **kw: lapi)
        monkeypatch.setattr(bi, "get_metrics", lambda *a, **kw: None)
        monkeypatch.setattr(bi, "send_telemetry", lambda *a, **kw: None)
        monkeypatch.setattr(bi, "send_webhook", lambda *a, **kw: None)
        bi.run_import(cfg, logging.getLogger("test_crowdsec_allowlists"))
        return [ip for c in lapi.add_decisions.call_args_list for ip in c.kwargs["ips"]]

    def test_allowlisted_address_not_imported(self, monkeypatch):
        assert self._run(monkeypatch, ["198.51.100.1"]) == ["198.51.100.2"]

    def test_preset_addresses_are_filtered(self, monkeypatch):
        source = BlocklistSource(name="Static", preset_values=["198.51.100.0/31", "198.51.100.9"])
        cfg = Config()
        cfg.machine_id, cfg.machine_password, cfg.dry_run = "m", "p", False
        cfg.telemetry_enabled = cfg.metrics_enabled = False
        cfg.heartbeat_interval = 0
        lapi = MagicMock()
        lapi.get_existing_ips.return_value = []
        lapi.get_allowlist_entries.return_value = ["198.51.100.1", "198.51.100.9"]
        lapi.add_decisions.side_effect = lambda ips, **kw: (len(ips), 0)
        monkeypatch.setattr(bi, "BLOCKLIST_SOURCES", [source])
        monkeypatch.setattr(bi, "create_lapi_client_from_config", lambda *a, **kw: lapi)
        monkeypatch.setattr(bi, "get_metrics", lambda *a, **kw: None)
        monkeypatch.setattr(bi, "send_telemetry", lambda *a, **kw: None)
        monkeypatch.setattr(bi, "send_webhook", lambda *a, **kw: None)
        bi.run_import(cfg, logging.getLogger("test_crowdsec_allowlists"))
        assert [ip for c in lapi.add_decisions.call_args_list for ip in c.kwargs["ips"]] == ["198.51.100.0/32"]

    def test_retrieval_failure_imports_nothing(self, monkeypatch):
        assert self._run(monkeypatch, None) == []

    def test_can_be_disabled(self, monkeypatch):
        assert self._run(monkeypatch, None, enabled=False) == ["198.51.100.1", "198.51.100.2"]


class TestIsPrivateOrReserved:
    @pytest.mark.parametrize("ip_str,expected", [
        ("10.0.0.1", True),
        ("10.255.255.255", True),
        ("172.16.0.1", True),
        ("172.31.255.255", True),
        ("192.168.1.1", True),
        ("127.0.0.1", True),
        ("127.255.255.255", True),
        ("0.0.0.1", True),
        ("100.64.0.1", True),      # CGNAT
        ("169.254.0.1", True),     # Link-local
        ("224.0.0.1", True),       # Multicast
        ("240.0.0.1", True),       # Reserved
        ("255.255.255.255", True), # Broadcast
        # Public IPs — should NOT be flagged
        ("1.2.3.4", False),
        ("8.0.0.1", False),
        ("203.0.113.1", False),
    ])
    def test_ipv4_ranges(self, ip_str, expected):
        ip = ipaddress.ip_address(ip_str)
        assert is_private_or_reserved(ip) is expected

    @pytest.mark.parametrize("ip_str,expected", [
        ("::1", True),              # Loopback
        ("fc00::1", True),          # Unique local
        ("fd00::1", True),          # Unique local
        ("fe80::1", True),          # Link-local
        ("ff02::1", True),          # Multicast
        ("::ffff:192.168.1.1", True),  # IPv4-mapped
        ("2001:db8::1", False),     # Documentation — public in this context
        ("2606:4700::1", False),    # Cloudflare — public
    ])
    def test_ipv6_ranges(self, ip_str, expected):
        ip = ipaddress.ip_address(ip_str)
        assert is_private_or_reserved(ip) is expected


# ===========================================================================
# 6. validate_enable_env_vars()
# ===========================================================================


class TestValidateEnableEnvVars:
    def test_valid_vars_pass(self, monkeypatch):
        monkeypatch.setenv("ENABLE_IPSUM", "true")
        monkeypatch.setenv("ENABLE_SPAMHAUS", "false")
        is_valid, errors = validate_enable_env_vars()
        assert is_valid is True
        assert errors == []

    def test_all_valid_bool_values(self, monkeypatch, clean_env):
        for val in ("true", "false", "1", "0", "yes", "no", "on", "off"):
            monkeypatch.setenv("ENABLE_IPSUM", val)
            is_valid, errors = validate_enable_env_vars()
            assert is_valid is True, f"Expected valid for ENABLE_IPSUM={val!r}"

    def test_invalid_value_returns_error(self, monkeypatch, clean_env):
        monkeypatch.setenv("ENABLE_IPSUM", "maybe")
        is_valid, errors = validate_enable_env_vars()
        assert is_valid is False
        assert len(errors) >= 1
        assert "ENABLE_IPSUM" in errors[0]

    def test_unknown_var_generates_warning_not_error(self, monkeypatch, clean_env, logger):
        monkeypatch.setenv("ENABLE_NONEXISTENT", "true")
        is_valid, errors = validate_enable_env_vars(logger=logger)
        # Unknown vars should not fail validation
        assert is_valid is True
        assert errors == []

    def test_no_enable_vars_passes(self, clean_env):
        is_valid, errors = validate_enable_env_vars()
        assert is_valid is True

    def test_mixed_valid_and_invalid(self, monkeypatch, clean_env):
        monkeypatch.setenv("ENABLE_IPSUM", "true")
        monkeypatch.setenv("ENABLE_SPAMHAUS", "bad_value")
        is_valid, errors = validate_enable_env_vars()
        assert is_valid is False

    def test_case_insensitive_bool(self, monkeypatch, clean_env):
        monkeypatch.setenv("ENABLE_IPSUM", "TRUE")
        is_valid, errors = validate_enable_env_vars()
        assert is_valid is True


class TestFindSimilarVars:
    def test_exact_substring_match(self):
        suggestions = find_similar_vars("ENABLE_IPSUM_TYPO", VALID_ENABLE_VARS)
        # "ENABLE_IPSUM" is a substring of "ENABLE_IPSUM_TYPO" (reversed check)
        assert "ENABLE_IPSUM" in suggestions

    def test_no_similarity_returns_empty(self):
        suggestions = find_similar_vars("ENABLE_ZZZZZ", VALID_ENABLE_VARS)
        # Very different — likely no match
        assert isinstance(suggestions, list)

    def test_similar_name_suggested(self):
        # "ENABLE_IPSU" is close to "ENABLE_IPSUM"
        suggestions = find_similar_vars("ENABLE_IPSU", VALID_ENABLE_VARS)
        assert "ENABLE_IPSUM" in suggestions


class TestValidateBoolValue:
    def test_valid_values(self):
        for val in ("true", "false", "1", "0", "yes", "no", "on", "off",
                    "TRUE", "FALSE", "Yes", "No"):
            is_valid, err = validate_bool_value("TEST_VAR", val)
            assert is_valid is True, f"Expected valid for {val!r}"

    def test_invalid_values(self):
        for val in ("maybe", "enabled", "disabled", "2", ""):
            is_valid, err = validate_bool_value("TEST_VAR", val)
            assert is_valid is False
            assert "TEST_VAR" in err


# ===========================================================================
# 7. CrowdSecLAPI — mocked HTTP
# ===========================================================================


class TestCrowdSecLAPIHealthCheck:
    def test_health_check_200(self, lapi, session_mock):
        session_mock.get.return_value = Mock(status_code=200)
        assert lapi.health_check() is True

    def test_health_check_403_is_reachable(self, lapi, session_mock):
        """403 means server is up but key is wrong — still reachable."""
        session_mock.get.return_value = Mock(status_code=403)
        assert lapi.health_check() is True

    def test_health_check_500_fails(self, lapi, session_mock):
        session_mock.get.return_value = Mock(status_code=500)
        assert lapi.health_check() is False

    def test_health_check_network_error(self, lapi, session_mock):
        import requests
        session_mock.get.side_effect = requests.RequestException("timeout")
        assert lapi.health_check() is False

    def test_health_check_uses_bouncer_session_for_bouncer_tls(self, logger):
        lapi_tls = CrowdSecLAPI(
            base_url="https://localhost:8080",
            api_key="",
            machine_id="",
            machine_password="",
            logger=logger,
            agent_cert_path="/certs/agent.pem",
            agent_key_path="/certs/agent-key.pem",
            bouncer_cert_path="/certs/bouncer.pem",
            bouncer_key_path="/certs/bouncer-key.pem",
        )
        lapi_tls.session = MagicMock()
        lapi_tls.bouncer_session = MagicMock()
        lapi_tls.bouncer_session.get.return_value = Mock(status_code=200)

        assert lapi_tls.health_check() is True
        lapi_tls.bouncer_session.get.assert_called_once()
        lapi_tls.session.get.assert_not_called()


class TestCrowdSecLAPIUserAgent:
    def test_lapi_user_agent_includes_version(self):
        with patch("blocklist_import.platform.system", return_value="Linux"):
            assert get_lapi_user_agent() == f"crowdsec-blocklist-import/{bi.__version__}"

    def test_lapi_headers_use_version_user_agent(self, lapi):
        assert lapi.bouncer_headers["User-Agent"] == (
            f"crowdsec-blocklist-import/{bi.__version__}"
        )

    def test_runtime_os_metadata_uses_os_release(self):
        os_release = {
            "ID": "debian",
            "ID_LIKE": "debian",
            "VERSION_ID": "12",
        }
        with patch("blocklist_import._read_os_release", return_value=os_release):
            assert get_runtime_os_metadata() == {
                "name": "debian",
                "family": "debian",
                "version": "12",
            }


class TestCrowdSecLAPITLS:
    def test_agent_tls_configures_write_session_cert_and_ca(self, logger):
        lapi_tls = CrowdSecLAPI(
            base_url="https://localhost:8080",
            api_key="ignored",
            machine_id="",
            machine_password="",
            logger=logger,
            ca_cert_path="/certs/ca.pem",
            agent_cert_path="/certs/agent.pem",
            agent_key_path="/certs/agent-key.pem",
        )
        assert lapi_tls.tls_enabled is True
        assert lapi_tls.agent_tls_enabled is True
        assert lapi_tls.session.cert == ("/certs/agent.pem", "/certs/agent-key.pem")
        assert lapi_tls.session.verify == "/certs/ca.pem"

    def test_bouncer_tls_configures_read_session_cert_and_ca(self, logger):
        lapi_tls = CrowdSecLAPI(
            base_url="https://localhost:8080",
            api_key="ignored",
            machine_id="",
            machine_password="",
            logger=logger,
            ca_cert_path="/certs/ca.pem",
            bouncer_cert_path="/certs/bouncer.pem",
            bouncer_key_path="/certs/bouncer-key.pem",
        )
        assert lapi_tls.tls_enabled is True
        assert lapi_tls.bouncer_tls_enabled is True
        assert lapi_tls.bouncer_session.cert == (
            "/certs/bouncer.pem",
            "/certs/bouncer-key.pem",
        )
        assert lapi_tls.bouncer_session.verify == "/certs/ca.pem"
        assert "X-Api-Key" not in lapi_tls.bouncer_headers

    def test_bouncer_tls_warns_when_lapi_url_is_not_https(self, logger):
        with patch.object(logger, "warning") as warning:
            CrowdSecLAPI(
                base_url="http://localhost:8080",
                api_key="",
                machine_id="",
                machine_password="",
                logger=logger,
                bouncer_cert_path="/certs/bouncer.pem",
                bouncer_key_path="/certs/bouncer-key.pem",
            )

        warning.assert_called_once()

    def test_agent_and_bouncer_tls_use_separate_sessions(self, logger):
        lapi_tls = CrowdSecLAPI(
            base_url="https://localhost:8080",
            api_key="ignored",
            machine_id="",
            machine_password="",
            logger=logger,
            ca_cert_path="/certs/ca.pem",
            agent_cert_path="/certs/agent.pem",
            agent_key_path="/certs/agent-key.pem",
            bouncer_cert_path="/certs/bouncer.pem",
            bouncer_key_path="/certs/bouncer-key.pem",
        )
        assert lapi_tls.session.cert == ("/certs/agent.pem", "/certs/agent-key.pem")
        assert lapi_tls.bouncer_session.cert == (
            "/certs/bouncer.pem",
            "/certs/bouncer-key.pem",
        )

    def test_ca_path_only_verifies_server_without_mtls(self, logger):
        lapi_tls = CrowdSecLAPI(
            base_url="https://localhost:8080",
            api_key="key",
            machine_id="machine",
            machine_password="password",
            logger=logger,
            ca_cert_path="/certs/crowdsec_lapi.pem",
        )
        assert lapi_tls.tls_enabled is False
        assert lapi_tls.session.verify == "/certs/crowdsec_lapi.pem"
        assert lapi_tls.bouncer_session.verify == "/certs/crowdsec_lapi.pem"
        assert lapi_tls.bouncer_headers["X-Api-Key"] == "key"

    def test_agent_tls_can_write_without_machine_credentials(self, logger):
        lapi_tls = CrowdSecLAPI(
            base_url="https://localhost:8080",
            api_key="",
            machine_id="",
            machine_password="",
            logger=logger,
            ca_cert_path="/certs/ca.pem",
            agent_cert_path="/certs/agent.pem",
            agent_key_path="/certs/agent-key.pem",
        )
        assert lapi_tls.can_write() is True

    def test_bouncer_tls_cannot_write_without_machine_credentials(self, logger):
        lapi_tls = CrowdSecLAPI(
            base_url="https://localhost:8080",
            api_key="",
            machine_id="",
            machine_password="",
            logger=logger,
            ca_cert_path="/certs/ca.pem",
            bouncer_cert_path="/certs/bouncer.pem",
            bouncer_key_path="/certs/bouncer-key.pem",
        )
        assert lapi_tls.can_write() is False

    def test_agent_tls_machine_login_can_use_cert_only_payload(self, logger):
        lapi_tls = CrowdSecLAPI(
            base_url="https://localhost:8080",
            api_key="",
            machine_id="",
            machine_password="",
            logger=logger,
            ca_cert_path="/certs/ca.pem",
            agent_cert_path="/certs/agent.pem",
            agent_key_path="/certs/agent-key.pem",
        )
        lapi_tls.session = MagicMock()
        lapi_tls.session.post.return_value = Mock(
            status_code=200,
            json=Mock(return_value={
                "token": "tls-jwt",
                "expire": "2099-01-01T00:00:00Z",
            }),
        )

        headers = lapi_tls._get_machine_headers()

        assert headers is not None
        assert headers["Authorization"] == "Bearer tls-jwt"
        login_payload = lapi_tls.session.post.call_args.kwargs["json"]
        assert login_payload == {"scenarios": ["external/blocklist"]}

    def test_agent_tls_machine_login_includes_credentials_when_configured(self, logger):
        lapi_tls = CrowdSecLAPI(
            base_url="https://localhost:8080",
            api_key="",
            machine_id="blocklist-import",
            machine_password="secret",
            logger=logger,
            ca_cert_path="/certs/ca.pem",
            agent_cert_path="/certs/agent.pem",
            agent_key_path="/certs/agent-key.pem",
        )
        lapi_tls.session = MagicMock()
        lapi_tls.session.post.return_value = Mock(
            status_code=200,
            json=Mock(return_value={
                "token": "tls-jwt",
                "expire": "2099-01-01T00:00:00Z",
            }),
        )

        headers = lapi_tls._get_machine_headers()

        assert headers is not None
        assert headers["Authorization"] == "Bearer tls-jwt"
        login_payload = lapi_tls.session.post.call_args.kwargs["json"]
        assert login_payload == {
            "machine_id": "blocklist-import",
            "password": "secret",
            "scenarios": ["external/blocklist"],
        }

    def test_non_tls_keeps_api_key_header(self, lapi):
        assert lapi.tls_enabled is False
        assert lapi.bouncer_headers["X-Api-Key"] == "testkey"

    def test_validate_lapi_tls_paths_requires_cert_key_pair(self):
        errors = validate_lapi_tls_paths(
            cert_path="/certs/agent.pem",
            cert_env_name="CROWDSEC_LAPI_AGENT_CERT_PATH",
            key_env_name="CROWDSEC_LAPI_AGENT_KEY_PATH",
        )
        assert any("must both be set" in error for error in errors)

    def test_validate_lapi_tls_paths_accepts_existing_files(self, tmp_path):
        ca = tmp_path / "ca.pem"
        cert = tmp_path / "client.pem"
        key = tmp_path / "client-key.pem"
        for path in (ca, cert, key):
            path.write_text("test")
        assert validate_lapi_tls_paths(str(ca), str(cert), str(key)) == []

    def test_validate_lapi_tls_paths_allows_ca_only(self, tmp_path):
        ca = tmp_path / "ca.pem"
        ca.write_text("test")
        assert validate_lapi_tls_paths(ca_cert_path=str(ca)) == []

    def test_validate_lapi_tls_paths_accepts_cert_key_without_ca(self, tmp_path):
        cert = tmp_path / "client.pem"
        key = tmp_path / "client-key.pem"
        for path in (cert, key):
            path.write_text("test")
        assert validate_lapi_tls_paths(cert_path=str(cert), key_path=str(key)) == []

    def test_warn_lapi_private_key_permissions_warns_for_loose_key(self, tmp_path, logger):
        key = tmp_path / "client-key.pem"
        key.write_text("test")
        key.chmod(0o644)
        with patch.object(logger, "warning") as warning:
            bi.warn_lapi_private_key_permissions(
                logger,
                {"CROWDSEC_LAPI_AGENT_KEY_PATH": str(key)},
            )
        warning.assert_called_once()


class TestCrowdSecLAPIGetExistingIPs:
    def test_returns_ip_set(self, lapi, session_mock):
        session_mock.get.return_value = streaming_response([
            {"value": "1.2.3.4"},
            {"value": "5.6.7.8"},
        ])
        existing = [i for i, _ in lapi.get_existing_ips()]
        assert "1.2.3.4" in existing
        assert "5.6.7.8" in existing

    def test_empty_decisions_list(self, lapi, session_mock):
        session_mock.get.return_value = streaming_response([])
        existing = lapi.get_existing_ips()
        assert existing == []

    def test_null_response_body(self, lapi, session_mock):
        session_mock.get.return_value = streaming_response(None)
        existing = lapi.get_existing_ips()
        assert existing == []

    def test_non_200_returns_empty(self, lapi, session_mock):
        session_mock.get.return_value = Mock(status_code=401)
        existing = lapi.get_existing_ips()
        assert existing == []

    def test_network_error_returns_empty(self, lapi, session_mock):
        import requests
        session_mock.get.side_effect = requests.RequestException("connection refused")
        existing = lapi.get_existing_ips()
        assert existing == []

    def test_json_parse_error_returns_empty(self, lapi, session_mock):
        session_mock.get.return_value = streaming_response(b"not json")
        existing = lapi.get_existing_ips()
        assert existing == []

    def test_bouncer_tls_uses_bouncer_session_for_decision_reads(self, logger):
        lapi_tls = CrowdSecLAPI(
            base_url="https://localhost:8080",
            api_key="",
            machine_id="",
            machine_password="",
            logger=logger,
            agent_cert_path="/certs/agent.pem",
            agent_key_path="/certs/agent-key.pem",
            bouncer_cert_path="/certs/bouncer.pem",
            bouncer_key_path="/certs/bouncer-key.pem",
        )
        lapi_tls.session = MagicMock()
        lapi_tls.bouncer_session = MagicMock()
        lapi_tls.bouncer_session.get.return_value = streaming_response(
            [{"value": "1.2.3.4"}]
        )

        existing = lapi_tls.get_existing_ips()

        assert existing == [("1.2.3.4", timedelta(seconds=0))]
        lapi_tls.bouncer_session.get.assert_called_once()
        lapi_tls.session.get.assert_not_called()
        headers = lapi_tls.bouncer_session.get.call_args.kwargs["headers"]
        assert "X-Api-Key" not in headers

    def test_agent_tls_with_api_key_reads_without_agent_cert(self, logger):
        lapi_tls = CrowdSecLAPI(
            base_url="https://localhost:8080",
            api_key="key",
            machine_id="",
            machine_password="",
            logger=logger,
            agent_cert_path="/certs/agent.pem",
            agent_key_path="/certs/agent-key.pem",
        )
        lapi_tls.session = MagicMock()
        lapi_tls.bouncer_session = MagicMock()
        lapi_tls.bouncer_session.cert = None
        lapi_tls.bouncer_session.get.return_value = streaming_response(
            [{"value": "5.6.7.8"}]
        )

        existing = lapi_tls.get_existing_ips()

        assert existing == [("5.6.7.8", timedelta(seconds=0))]
        assert lapi_tls.bouncer_session.cert is None
        assert lapi_tls.bouncer_headers["X-Api-Key"] == "key"
        lapi_tls.bouncer_session.get.assert_called_once()
        lapi_tls.session.get.assert_not_called()


class TestExistingDecisionsStreaming:
    """Issue #134: get_existing_ips must not materialize the full
    decisions response (response text + parsed dicts + tuple list)."""

    DECISIONS = [
        {"value": "1.2.3.4", "duration": "24h", "scenario": "external/blocklist",
         "origin": "blocklist-import", "scope": "Ip", "type": "ban", "id": 1},
        {"value": "5.6.7.8", "duration": "1h30m", "scenario": "x\u00e9y",
         "origin": "blocklist-import", "scope": "Ip", "type": "ban", "id": 2},
        {"value": "2001:db8::1", "duration": "0s", "id": 3},
    ]
    EXPECTED = {
        ("1.2.3.4", timedelta(hours=24)),
        ("5.6.7.8", timedelta(hours=1, minutes=30)),
        ("2001:db8::1", timedelta(0)),
    }

    def test_chunk_boundaries_every_offset(self):
        body = jsonlib.dumps(self.DECISIONS).encode()
        for offset in range(len(body) + 1):
            response = Mock(
                status_code=200,
                iter_content=Mock(return_value=iter([body[:offset], body[offset:]])),
            )
            got = set(bi._iter_decision_tuples(response))
            assert got == self.EXPECTED, f"split at byte {offset}"

    def test_tiny_chunks(self, lapi, session_mock):
        session_mock.get.return_value = streaming_response(
            self.DECISIONS, chunk_size=3
        )
        assert set(lapi.get_existing_ips()) == self.EXPECTED
        # Streaming must be requested, with the configured ceiling.
        kwargs = session_mock.get.call_args.kwargs
        assert kwargs["stream"] is True
        assert kwargs["params"] == {"limit": 500000}

    def test_duplicate_tuples_collapse(self, lapi, session_mock):
        session_mock.get.return_value = streaming_response(
            [{"value": "1.2.3.4", "duration": "24h"}] * 5
        )
        assert lapi.get_existing_ips() == [("1.2.3.4", timedelta(hours=24))]

    def test_truncated_json_returns_empty_all_or_nothing(self, lapi, session_mock):
        body = jsonlib.dumps(self.DECISIONS).encode()
        session_mock.get.return_value = streaming_response(body[: len(body) // 2])
        assert lapi.get_existing_ips() == []

    def test_non_array_body_returns_empty(self, lapi, session_mock):
        session_mock.get.return_value = streaming_response({"value": "1.2.3.4"})
        assert lapi.get_existing_ips() == []

    def test_limit_param_and_truncation_warning(self, lapi, session_mock, logger):
        lapi.existing_decisions_limit = 3
        session_mock.get.return_value = streaming_response(self.DECISIONS)
        with patch.object(logger, "warning") as warning:
            existing = lapi.get_existing_ips()
        assert set(existing) == self.EXPECTED
        assert session_mock.get.call_args.kwargs["params"] == {"limit": 3}
        assert any(
            "EXISTING_DECISIONS_LIMIT" in str(call) for call in warning.call_args_list
        )

    def test_below_limit_no_truncation_warning(self, lapi, session_mock, logger):
        lapi.existing_decisions_limit = 4
        session_mock.get.return_value = streaming_response(self.DECISIONS)
        with patch.object(logger, "warning") as warning:
            lapi.get_existing_ips()
        assert not any(
            "EXISTING_DECISIONS_LIMIT" in str(call)
            for call in warning.call_args_list
        )

    def test_valueless_entries_count_toward_ceiling(self, lapi, session_mock, logger):
        lapi.existing_decisions_limit = 2
        session_mock.get.return_value = streaming_response(
            [{"value": "1.2.3.4", "duration": "24h"}, {"duration": "24h"}]
        )
        with patch.object(logger, "warning") as warning:
            existing = lapi.get_existing_ips()
        assert existing == [("1.2.3.4", timedelta(hours=24))]
        assert any(
            "EXISTING_DECISIONS_LIMIT" in str(call) for call in warning.call_args_list
        )

    def test_bouncer_fallback_streams(self, lapi, session_mock):
        session_mock.get.return_value = streaming_response(
            self.DECISIONS, chunk_size=7
        )
        assert set(lapi._get_existing_ips_via_bouncer()) == self.EXPECTED
        kwargs = session_mock.get.call_args.kwargs
        assert kwargs["stream"] is True
        assert kwargs["params"] == {"limit": 500000}

    def test_bouncer_fallback_parse_failure_returns_empty(self, lapi, session_mock):
        session_mock.get.return_value = streaming_response(b"[{\"value\": ")
        assert lapi._get_existing_ips_via_bouncer() == []

    def test_machine_403_falls_back_to_bouncer_stream(self, logger):
        obj = CrowdSecLAPI(
            base_url="http://localhost:8080",
            api_key="",
            machine_id="m",
            machine_password="p",
            logger=logger,
        )
        obj.session = MagicMock()
        obj.bouncer_session = MagicMock()
        obj._get_machine_headers = Mock(return_value={"Authorization": "Bearer x"})
        obj.session.get.return_value = Mock(status_code=403)
        obj.bouncer_session.get.return_value = streaming_response(
            self.DECISIONS, chunk_size=5
        )
        assert set(obj.get_existing_ips()) == self.EXPECTED
        assert obj.bouncer_session.get.call_args.kwargs["stream"] is True

    def test_memory_peak_well_below_response_json_baseline(self, logger):
        # 500k full decision dicts, the reporter's OOM scale. The payload
        # is built before tracing so only parse peaks are measured.
        count = 500_000
        parts = ["["]
        for i in range(count):
            if i:
                parts.append(",")
            parts.append(
                '{"id":%d,"origin":"blocklist-import","scope":"Ip",'
                '"value":"10.%d.%d.%d","type":"ban",'
                '"scenario":"external/blocklist (Feed)",'
                '"duration":"23h59m59s","until":"2026-12-14T00:00:00Z"}'
                % (i, (i >> 16) & 255, (i >> 8) & 255, i & 255)
            )
        parts.append("]")
        body = "".join(parts).encode()
        del parts

        tracemalloc.start()
        baseline = jsonlib.loads(body)
        _, baseline_peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        assert len(baseline) == count
        del baseline

        chunks = [body[i:i + 65536] for i in range(0, len(body), 65536)]
        response = Mock(
            status_code=200, iter_content=Mock(return_value=iter(chunks))
        )
        tracemalloc.start()
        collected = bi._collect_existing_decisions(response, count, logger)
        _, stream_peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        assert len(collected) == count
        assert stream_peak < 0.40 * baseline_peak, (
            f"streaming peak {stream_peak / 2**20:.1f} MiB vs "
            f"response.json() baseline {baseline_peak / 2**20:.1f} MiB"
        )


class TestExistingDecisionsLimitConfig:
    def test_default(self, clean_env):
        assert Config.from_env().existing_decisions_limit == 500000

    def test_env_override(self, clean_env, monkeypatch):
        monkeypatch.setenv("EXISTING_DECISIONS_LIMIT", "12345")
        assert Config.from_env().existing_decisions_limit == 12345

    @pytest.mark.parametrize("raw", ["abc", "0", "-5", "1.5"])
    def test_invalid_falls_back(self, clean_env, monkeypatch, raw):
        monkeypatch.setenv("EXISTING_DECISIONS_LIMIT", raw)
        assert Config.from_env().existing_decisions_limit == 500000


class TestCrowdSecLAPIAddDecisions:
    def _mock_machine_auth(self, lapi, session_mock):
        """Pre-populate a valid JWT so add_decisions doesn't need to authenticate."""
        lapi.jwt_token = "fake-jwt-token"
        lapi.jwt_expires = time.time() + 3600

    def test_success_returns_counts(self, lapi, session_mock):
        self._mock_machine_auth(lapi, session_mock)
        session_mock.post.return_value = Mock(status_code=200)
        ok, failed = lapi.add_decisions(
            ips=["1.2.3.4", "5.6.7.8"],
            duration="24h",
            reason="test",
            decision_type="ban",
            origin="test",
            scenario="test/blocklist",
        )
        assert ok == 2
        assert failed == 0

    def test_201_accepted(self, lapi, session_mock):
        self._mock_machine_auth(lapi, session_mock)
        session_mock.post.return_value = Mock(status_code=201)
        ok, failed = lapi.add_decisions(
            ips=["1.2.3.4"],
            duration="24h",
            reason="test",
            decision_type="ban",
            origin="test",
            scenario="test/blocklist",
        )
        assert ok == 1
        assert failed == 0

    def test_lapi_error_returns_zero_ok(self, lapi, session_mock):
        self._mock_machine_auth(lapi, session_mock)
        session_mock.post.return_value = Mock(
            status_code=400,
            text="bad request",
        )
        ok, failed = lapi.add_decisions(
            ips=["1.2.3.4"],
            duration="24h",
            reason="test",
            decision_type="ban",
            origin="test",
            scenario="test/blocklist",
        )
        assert ok == 0
        assert failed == 1

    def test_empty_ips_returns_zero_zero(self, lapi, session_mock):
        ok, failed = lapi.add_decisions(
            ips=[],
            duration="24h",
            reason="test",
            decision_type="ban",
            origin="test",
            scenario="test/blocklist",
        )
        assert ok == 0
        assert failed == 0

    def test_cidr_gets_range_scope(self, lapi, session_mock):
        """Verify CIDR entries use 'Range' scope, single IPs use 'Ip' scope."""
        self._mock_machine_auth(lapi, session_mock)
        session_mock.post.return_value = Mock(status_code=200)
        lapi.add_decisions(
            ips=["1.2.3.4", "203.0.113.0/24"],
            duration="24h",
            reason="test",
            decision_type="ban",
            origin="test",
            scenario="test",
        )
        call_kwargs = session_mock.post.call_args
        payload = call_kwargs[1]["json"] if "json" in call_kwargs[1] else call_kwargs[0][1]
        decisions = payload[0]["decisions"]
        scopes = {d["value"]: d["scope"] for d in decisions}
        assert scopes["1.2.3.4"] == "Ip"
        assert scopes["203.0.113.0/24"] == "Range"

    def test_no_machine_credentials_fails(self, session_mock, logger):
        """add_decisions without machine credentials returns (0, n)."""
        lapi_no_creds = CrowdSecLAPI(
            base_url="http://localhost:8080",
            api_key="key",
            machine_id="",
            machine_password="",
            logger=logger,
        )
        ok, failed = lapi_no_creds.add_decisions(
            ips=["1.2.3.4"],
            duration="24h",
            reason="test",
            decision_type="ban",
            origin="test",
            scenario="test",
        )
        assert ok == 0
        assert failed == 1

    def test_network_error_returns_failed(self, lapi, session_mock):
        self._mock_machine_auth(lapi, session_mock)
        import requests
        session_mock.post.side_effect = requests.RequestException("reset")
        ok, failed = lapi.add_decisions(
            ips=["1.2.3.4"],
            duration="24h",
            reason="test",
            decision_type="ban",
            origin="test",
            scenario="test",
        )
        assert ok == 0
        assert failed == 1


class TestCrowdSecLAPIMachineAuth:
    def test_get_machine_token_success(self, lapi, session_mock):
        session_mock.post.return_value = Mock(
            status_code=200,
            json=Mock(return_value={
                "token": "jwt-abc123",
                "expire": "2099-01-01T00:00:00Z",
            }),
        )
        token = lapi._get_machine_token()
        assert token == "jwt-abc123"
        assert lapi.jwt_token == "jwt-abc123"

    def test_get_machine_token_cached(self, lapi, session_mock):
        """Second call uses cached token without network request."""
        lapi.jwt_token = "cached-token"
        lapi.jwt_expires = time.time() + 7200
        token = lapi._get_machine_token()
        assert token == "cached-token"
        session_mock.post.assert_not_called()

    def test_get_machine_token_expired_refreshes(self, lapi, session_mock):
        """Expired token triggers a new login."""
        lapi.jwt_token = "old-token"
        lapi.jwt_expires = time.time() - 1  # expired
        session_mock.post.return_value = Mock(
            status_code=200,
            json=Mock(return_value={"token": "new-token", "expire": ""}),
        )
        token = lapi._get_machine_token()
        assert token == "new-token"

    def test_get_machine_token_no_credentials(self, session_mock, logger):
        lapi_no_creds = CrowdSecLAPI(
            base_url="http://localhost:8080",
            api_key="key",
            machine_id="",
            machine_password="",
            logger=logger,
        )
        token = lapi_no_creds._get_machine_token()
        assert token is None

    def test_get_machine_token_401(self, lapi, session_mock):
        session_mock.post.return_value = Mock(
            status_code=401,
            text="unauthorized",
        )
        token = lapi._get_machine_token()
        assert token is None

    def test_get_machine_token_network_error(self, lapi, session_mock):
        import requests
        session_mock.post.side_effect = requests.RequestException("timeout")
        token = lapi._get_machine_token()
        assert token is None

    def test_can_write_with_credentials(self, lapi):
        assert lapi.can_write() is True

    def test_can_write_without_credentials(self, session_mock, logger):
        lapi_no_creds = CrowdSecLAPI(
            base_url="http://localhost:8080",
            api_key="key",
            machine_id="",
            machine_password="",
            logger=logger,
        )
        assert lapi_no_creds.can_write() is False


class TestCrowdSecLAPIHeartbeat:
    def test_heartbeat_success(self, lapi, session_mock):
        lapi.jwt_token = "fake-jwt-token"
        lapi.jwt_expires = time.time() + 3600
        session_mock.get.return_value = Mock(status_code=200)

        assert lapi.heartbeat() is True

        session_mock.get.assert_called_once()
        args, kwargs = session_mock.get.call_args
        assert args[0] == "http://localhost:8080/v1/heartbeat"
        assert kwargs["headers"]["Authorization"] == "Bearer fake-jwt-token"
        assert kwargs["headers"]["User-Agent"] == (
            f"crowdsec-blocklist-import/{bi.__version__}"
        )

    def test_heartbeat_without_machine_auth_returns_false(self, session_mock, logger):
        lapi_no_creds = CrowdSecLAPI(
            base_url="http://localhost:8080",
            api_key="key",
            machine_id="",
            machine_password="",
            logger=logger,
        )
        lapi_no_creds.session = session_mock

        assert lapi_no_creds.heartbeat() is False
        session_mock.get.assert_not_called()

    def test_heartbeat_non_200_returns_false(self, lapi, session_mock):
        lapi.jwt_token = "fake-jwt-token"
        lapi.jwt_expires = time.time() + 3600
        session_mock.get.return_value = Mock(status_code=403, text="forbidden")

        assert lapi.heartbeat() is False


class TestCrowdSecLAPIUsageMetrics:
    def test_send_usage_metrics_success(self, lapi, session_mock):
        lapi.jwt_token = "fake-jwt-token"
        lapi.jwt_expires = time.time() + 3600
        lapi.startup_timestamp = 42
        session_mock.post.return_value = Mock(status_code=201)

        with patch("blocklist_import.get_runtime_os_metadata", return_value={
            "name": "debian",
            "family": "debian",
            "version": "12",
        }):
            assert lapi.send_usage_metrics() is True

        session_mock.post.assert_called_once()
        args, kwargs = session_mock.post.call_args
        assert args[0] == "http://localhost:8080/v1/usage-metrics"
        assert kwargs["headers"]["Authorization"] == "Bearer fake-jwt-token"
        assert kwargs["json"] == {
            "log_processors": [
                {
                    "version": bi.__version__,
                    "os": {
                        "name": "debian",
                        "family": "debian",
                        "version": "12",
                    },
                    "utc_startup_timestamp": 42,
                    "metrics": [],
                    "feature_flags": [],
                    "datasources": {},
                    "hub_items": {},
                }
            ]
        }

    def test_send_usage_metrics_without_machine_auth_returns_false(
        self, session_mock, logger
    ):
        lapi_no_creds = CrowdSecLAPI(
            base_url="http://localhost:8080",
            api_key="key",
            machine_id="",
            machine_password="",
            logger=logger,
        )
        lapi_no_creds.session = session_mock

        assert lapi_no_creds.send_usage_metrics() is False
        session_mock.post.assert_not_called()

    def test_send_usage_metrics_non_success_returns_false(self, lapi, session_mock):
        lapi.jwt_token = "fake-jwt-token"
        lapi.jwt_expires = time.time() + 3600
        session_mock.post.return_value = Mock(status_code=422, text="invalid")

        assert lapi.send_usage_metrics() is False


# ===========================================================================
# 8. fetch_blocklist()
# ===========================================================================


class TestFetchBlocklist:
    def _make_response(self, lines, status=200):
        """Create a mock streaming response yielding lines as bytes."""
        resp = Mock()
        resp.status_code = status
        resp.raise_for_status = Mock()
        resp.iter_lines.return_value = [
            line.encode("utf-8") if isinstance(line, str) else line
            for line in lines
        ]
        return resp

    def test_basic_fetch(self, dummy_source, logger, session_mock):
        resp = self._make_response(["1.2.3.4", "5.6.7.8"])
        session_mock.get.return_value = resp
        seen = set()
        allowlist = Allowlist()
        stats = ImportStats()
        config = Config()
        non_expiring_known_ips: list[str] = []
        expiring_known_ips: list[str] = []
        new_ips, refreshed_ips, result = fetch_blocklist(session_mock, dummy_source, config, seen, non_expiring_known_ips, expiring_known_ips, allowlist, stats, logger)
        assert "1.2.3.4" in new_ips
        assert "5.6.7.8" in new_ips
        assert result.success is True
        assert result.new_unique_ip_count == 2

    def test_deduplication_against_seen(self, dummy_source, logger, session_mock):
        resp = self._make_response(["1.2.3.4", "5.6.7.8"])
        session_mock.get.return_value = resp
        seen = {"1.2.3.4"}
        allowlist = Allowlist()
        stats = ImportStats()
        config = Config()
        non_expiring_known_ips: list[str] = ["1.2.3.4"]
        expiring_known_ips: list[str] = []
        new_ips, refreshed_ips, result = fetch_blocklist(session_mock, dummy_source, config, seen, non_expiring_known_ips, expiring_known_ips, allowlist, stats, logger)
        assert "1.2.3.4" not in new_ips
        assert "5.6.7.8" in new_ips

    def test_allowlist_filters(self, dummy_source, logger, session_mock):
        resp = self._make_response(["1.2.3.4", "5.6.7.8"])
        session_mock.get.return_value = resp
        seen = set()
        allowlist = Allowlist()
        allowlist.add_entry("1.2.3.4")
        stats = ImportStats()
        config = Config()
        non_expiring_known_ips: list[str] = []
        expiring_known_ips: list[str] = []
        new_ips, refreshed_ips, result = fetch_blocklist(session_mock, dummy_source, config, seen, non_expiring_known_ips, expiring_known_ips, allowlist, stats, logger)
        assert "1.2.3.4" not in new_ips
        assert "5.6.7.8" in new_ips

    def test_comment_lines_skipped(self, dummy_source, logger, session_mock):
        resp = self._make_response(["# comment", "1.2.3.4"])
        session_mock.get.return_value = resp
        seen = set()
        allowlist = Allowlist()
        stats = ImportStats()
        config = Config()
        non_expiring_known_ips: list[str] = []
        expiring_known_ips: list[str] = []
        new_ips, refreshed_ips, result = fetch_blocklist(session_mock, dummy_source, config, seen, non_expiring_known_ips, expiring_known_ips, allowlist, stats, logger)
        assert "1.2.3.4" in new_ips
        assert len(new_ips) == 1

    def test_network_error_returns_failure(self, dummy_source, logger, session_mock):
        import requests
        session_mock.get.side_effect = requests.RequestException("connection refused")
        seen = set()
        allowlist = Allowlist()
        stats = ImportStats()
        config = Config()
        non_expiring_known_ips: list[str] = []
        expiring_known_ips: list[str] = []
        new_ips, refreshed_ips, result = fetch_blocklist(session_mock, dummy_source, config, seen, non_expiring_known_ips, expiring_known_ips, allowlist, stats, logger)
        assert new_ips == []
        assert result.success is False
        assert result.error_type == "fetch"

    def test_http_error_returns_failure(self, dummy_source, logger, session_mock):
        import requests
        resp = Mock()
        resp.raise_for_status.side_effect = requests.HTTPError("404 Not Found")
        session_mock.get.return_value = resp
        seen = set()
        allowlist = Allowlist()
        stats = ImportStats()
        config = Config()
        non_expiring_known_ips: list[str] = []
        expiring_known_ips: list[str] = []
        new_ips, refreshed_ips, result = fetch_blocklist(session_mock, dummy_source, config, seen, non_expiring_known_ips, expiring_known_ips, allowlist, stats, logger)
        assert result.success is False

    def test_parse_errors_tracked(self, dummy_source, logger, session_mock):
        resp = self._make_response(["bad-token", "1.2.3.4"])
        session_mock.get.return_value = resp
        seen = set()
        allowlist = Allowlist()
        stats = ImportStats()
        config = Config()
        non_expiring_known_ips: list[str] = []
        expiring_known_ips: list[str] = []
        new_ips, refreshed_ips, result = fetch_blocklist(session_mock, dummy_source, config, seen, non_expiring_known_ips, expiring_known_ips, allowlist, stats, logger)
        assert "bad-token" in result.parse_errors
        assert result.success is True

    def test_latin1_fallback_encoding(self, dummy_source, logger, session_mock):
        """Lines that fail UTF-8 but succeed as latin-1 are processed."""
        # Create a byte string that's valid latin-1 but not UTF-8, but
        # produces a valid IP when decoded as latin-1
        resp = Mock()
        resp.raise_for_status = Mock()
        # "1.2.3.4" in latin-1 is just ASCII, so use a pure-ASCII line to avoid issues
        resp.iter_lines.return_value = [
            "1.2.3.4".encode("utf-8"),
            # Byte sequence that fails utf-8 but we handle gracefully
            bytes([0xFF, 0xFE, 0x31, 0x2E, 0x32, 0x2E, 0x33, 0x2E, 0x35]),
        ]
        session_mock.get.return_value = resp
        seen = set()
        allowlist = Allowlist()
        stats = ImportStats()
        config = Config()
        non_expiring_known_ips: list[str] = []
        expiring_known_ips: list[str] = []
        new_ips, refreshed_ips, result = fetch_blocklist(session_mock, dummy_source, config, seen, non_expiring_known_ips, expiring_known_ips, allowlist, stats, logger)
        # At minimum 1.2.3.4 should succeed
        assert "1.2.3.4" in new_ips
        assert result.success is True

    def test_duration_recorded(self, dummy_source, logger, session_mock):
        resp = self._make_response(["1.2.3.4"])
        session_mock.get.return_value = resp
        seen = set()
        allowlist = Allowlist()
        stats = ImportStats()
        config = Config()
        non_expiring_known_ips: list[str] = []
        expiring_known_ips: list[str] = []
        _, _, result = fetch_blocklist(session_mock, dummy_source, config, seen, non_expiring_known_ips, expiring_known_ips, allowlist, stats, logger)
        assert result.duration >= 0.0

    def test_private_ips_not_included(self, dummy_source, logger, session_mock):
        resp = self._make_response(["192.168.1.1", "10.0.0.1", "1.2.3.4"])
        session_mock.get.return_value = resp
        seen = set()
        allowlist = Allowlist()
        stats = ImportStats()
        config = Config()
        non_expiring_known_ips: list[str] = []
        expiring_known_ips: list[str] = []
        new_ips, refreshed_ips, result = fetch_blocklist(session_mock, dummy_source, config, seen, non_expiring_known_ips, expiring_known_ips, allowlist, stats, logger)
        assert "192.168.1.1" not in new_ips
        assert "10.0.0.1" not in new_ips
        assert "1.2.3.4" in new_ips


# ===========================================================================
# 9. Webhook formatting
# ===========================================================================


class TestWebhookFormatting:
    @pytest.fixture()
    def stats_ok(self):
        s = ImportStats()
        s.sources_ok = 5
        s.sources_failed = 0
        s.new_ips = 1000
        s.imported_ok = 1000
        s.imported_failed = 0
        s.duration_seconds = 12.3
        return s

    @pytest.fixture()
    def stats_partial_fail(self):
        s = ImportStats()
        s.sources_ok = 4
        s.sources_failed = 1
        s.new_ips = 800
        s.imported_ok = 750
        s.imported_failed = 50
        s.duration_seconds = 9.9
        return s

    # --- Discord ---
    def test_discord_success_color(self, stats_ok):
        payload = _format_discord_webhook(stats_ok)
        assert "embeds" in payload
        embed = payload["embeds"][0]
        assert embed["color"] == 0x2ECC71  # green

    def test_discord_failure_color(self, stats_partial_fail):
        payload = _format_discord_webhook(stats_partial_fail)
        embed = payload["embeds"][0]
        assert embed["color"] == 0xE74C3C  # red

    def test_discord_fields_present(self, stats_ok):
        payload = _format_discord_webhook(stats_ok)
        fields = {f["name"]: f["value"] for f in payload["embeds"][0]["fields"]}
        assert "Sources" in fields
        assert "New IPs" in fields
        assert "Imported" in fields
        assert "Duration" in fields

    def test_discord_failed_field_only_when_failures(self, stats_ok, stats_partial_fail):
        payload_ok = _format_discord_webhook(stats_ok)
        fields_ok = [f["name"] for f in payload_ok["embeds"][0]["fields"]]
        assert "Failed" not in fields_ok

        payload_fail = _format_discord_webhook(stats_partial_fail)
        fields_fail = [f["name"] for f in payload_fail["embeds"][0]["fields"]]
        assert "Failed" in fields_fail

    def test_discord_contains_version(self, stats_ok):
        payload = _format_discord_webhook(stats_ok)
        footer = payload["embeds"][0]["footer"]["text"]
        assert bi.__version__ in footer

    # --- Slack ---
    def test_slack_has_text(self, stats_ok):
        payload = _format_slack_webhook(stats_ok)
        assert "text" in payload
        assert len(payload["text"]) > 0

    def test_slack_success_emoji(self, stats_ok):
        payload = _format_slack_webhook(stats_ok)
        assert ":white_check_mark:" in payload["text"]

    def test_slack_failure_emoji(self, stats_partial_fail):
        payload = _format_slack_webhook(stats_partial_fail)
        assert ":warning:" in payload["text"]

    def test_slack_includes_stats(self, stats_ok):
        payload = _format_slack_webhook(stats_ok)
        assert str(stats_ok.new_ips) in payload["text"]
        assert str(stats_ok.imported_ok) in payload["text"]

    def test_slack_failure_count_only_when_nonzero(self, stats_ok, stats_partial_fail):
        ok_text = _format_slack_webhook(stats_ok)["text"]
        assert "Failed" not in ok_text

        fail_text = _format_slack_webhook(stats_partial_fail)["text"]
        assert "Failed" in fail_text

    # --- Generic ---
    def test_generic_event_field(self, stats_ok):
        payload = _format_generic_webhook(stats_ok)
        assert payload["event"] == "blocklist_import_complete"

    def test_generic_all_fields_present(self, stats_ok):
        payload = _format_generic_webhook(stats_ok)
        for key in ("version", "sources_ok", "sources_failed", "new_ips",
                    "imported_ok", "imported_failed", "duration_seconds"):
            assert key in payload, f"Missing key: {key}"

    def test_generic_values_match_stats(self, stats_ok):
        payload = _format_generic_webhook(stats_ok)
        assert payload["sources_ok"] == stats_ok.sources_ok
        assert payload["new_ips"] == stats_ok.new_ips
        assert payload["imported_ok"] == stats_ok.imported_ok

    def test_generic_duration_rounded(self, stats_ok):
        stats_ok.duration_seconds = 12.3456789
        payload = _format_generic_webhook(stats_ok)
        assert payload["duration_seconds"] == round(12.3456789, 1)


# ===========================================================================
# 10. AbuseIPDB API
# ===========================================================================


class TestFetchAbuseIPDB:
    def _make_config(self, api_key="testkey", min_confidence=90, limit=10000):
        cfg = Config()
        cfg.abuseipdb_api_key = api_key
        cfg.abuseipdb_min_confidence = min_confidence
        cfg.abuseipdb_limit = limit
        cfg.fetch_timeout = 30
        return cfg

    def _make_response(self, lines, status=200):
        """Create a mock streaming response yielding lines as bytes."""
        resp = Mock()
        resp.status_code = status
        resp.raise_for_status = Mock()
        resp.iter_lines.return_value = [
            line.encode("utf-8") if isinstance(line, str) else line
            for line in lines
        ]
        return resp

    def test_successful_fetch(self, dummy_abuse_ipdb_source, logger, session_mock):
        cfg = self._make_config()
        resp = self._make_response(["1.2.3.4", "5.6.7.8"])
        resp.raise_for_status = Mock()
        resp.text = "1.2.3.4\n5.6.7.8\n# comment\n"
        session_mock.get.return_value = resp

        seen = set()
        allowlist = Allowlist()
        stats = ImportStats()
        non_expiring_known_ips: list[str] = []
        expiring_known_ips: list[str] = []
        new_ips, refreshed_ips, result = fetch_blocklist(session_mock, dummy_abuse_ipdb_source, cfg, seen, non_expiring_known_ips, expiring_known_ips, allowlist, stats, logger)

        assert "1.2.3.4" in new_ips
        assert "5.6.7.8" in new_ips
        assert result.success is True

    def test_comments_ignored(self, dummy_abuse_ipdb_source, logger, session_mock):
        cfg = self._make_config()
        resp = self._make_response(["1.2.3.4"])
        resp.raise_for_status = Mock()
        resp.text = "# header\n1.2.3.4\n"
        session_mock.get.return_value = resp

        seen = set()
        allowlist = Allowlist()
        stats = ImportStats()
        non_expiring_known_ips: list[str] = []
        expiring_known_ips: list[str] = []
        new_ips, refreshed_ips, result = fetch_blocklist(session_mock, dummy_abuse_ipdb_source, cfg, seen, non_expiring_known_ips, expiring_known_ips, allowlist, stats, logger)
        assert "1.2.3.4" in new_ips
        assert len(new_ips) == 1

    def test_private_ips_filtered(self, dummy_abuse_ipdb_source, logger, session_mock):
        cfg = self._make_config()
        resp = self._make_response(["1.2.3.4", "5.6.7.8"])
        resp.raise_for_status = Mock()
        resp.text = "192.168.1.1\n1.2.3.4\n"
        session_mock.get.return_value = resp

        seen = set()
        allowlist = Allowlist()
        stats = ImportStats()
        non_expiring_known_ips: list[str] = []
        expiring_known_ips: list[str] = []
        new_ips, refreshed_ips, result = fetch_blocklist(session_mock, dummy_abuse_ipdb_source, cfg, seen, non_expiring_known_ips, expiring_known_ips, allowlist, stats, logger)
        assert "192.168.1.1" not in new_ips
        assert "1.2.3.4" in new_ips

    def test_allowlisted_ips_filtered(self, dummy_abuse_ipdb_source, logger, session_mock):
        cfg = self._make_config()
        resp = self._make_response(["1.2.3.4", "5.6.7.8"])
        resp.raise_for_status = Mock()
        resp.text = "1.2.3.4\n5.6.7.8\n"
        session_mock.get.return_value = resp

        seen = set()
        allowlist = Allowlist()
        allowlist.add_entry("1.2.3.4")
        stats = ImportStats()
        non_expiring_known_ips: list[str] = []
        expiring_known_ips: list[str] = []
        new_ips, refreshed_ips, result = fetch_blocklist(session_mock, dummy_abuse_ipdb_source, cfg, seen, non_expiring_known_ips, expiring_known_ips, allowlist, stats, logger)
        assert "1.2.3.4" not in new_ips
        assert "5.6.7.8" in new_ips

    def test_deduplication_against_seen(self, dummy_abuse_ipdb_source, logger, session_mock):
        cfg = self._make_config()
        resp = self._make_response(["1.2.3.4", "5.6.7.8"])
        resp.raise_for_status = Mock()
        resp.text = "1.2.3.4\n5.6.7.8\n"
        session_mock.get.return_value = resp

        seen = {"1.2.3.4"}
        allowlist = Allowlist()
        stats = ImportStats()
        non_expiring_known_ips: list[str] = ["1.2.3.4"]
        expiring_known_ips: list[str] = []
        new_ips, refreshed_ips, result = fetch_blocklist(session_mock, dummy_abuse_ipdb_source, cfg, seen, non_expiring_known_ips, expiring_known_ips, allowlist, stats, logger)
        assert "1.2.3.4" not in new_ips
        assert "5.6.7.8" in new_ips

    def test_empty_api_key_returns_empty(self, dummy_abuse_ipdb_source, logger, session_mock):
        cfg = self._make_config(api_key="")
        seen = set()
        allowlist = Allowlist()
        stats = ImportStats()
        non_expiring_known_ips: list[str] = []
        expiring_known_ips: list[str] = []
        new_ips, refreshed_ips, result = fetch_blocklist(session_mock, dummy_abuse_ipdb_source, cfg, seen, non_expiring_known_ips, expiring_known_ips, allowlist, stats, logger)
        assert new_ips == []
        assert result.success is False
        session_mock.get.assert_not_called()

    def test_network_error_returns_failure(self, dummy_abuse_ipdb_source, logger, session_mock):
        """On network error, fetch_abuseipdb_api returns an empty list and failed result."""
        cfg = self._make_config()
        import requests
        session_mock.get.side_effect = requests.RequestException("timeout")
        seen = set()
        allowlist = Allowlist()
        stats = ImportStats()
        non_expiring_known_ips: list[str] = []
        expiring_known_ips: list[str] = []
        new_ips, refreshed_ips, result = fetch_blocklist(session_mock, dummy_abuse_ipdb_source, cfg, seen, non_expiring_known_ips, expiring_known_ips, allowlist, stats, logger)
        assert new_ips == []
        assert result.success is False
        assert result.error_type == "fetch"
        assert result.error_exception is not None

    def test_http_error_returns_failure(self, dummy_abuse_ipdb_source, logger, session_mock):
        """On HTTP error, fetch_abuseipdb_api returns an empty list and failed result."""
        cfg = self._make_config()
        import requests
        resp = self._make_response(["1.2.3.4", "5.6.7.8"])
        resp.raise_for_status.side_effect = requests.HTTPError("429 Too Many Requests")
        session_mock.get.return_value = resp

        seen = set()
        allowlist = Allowlist()
        stats = ImportStats()
        non_expiring_known_ips: list[str] = []
        expiring_known_ips: list[str] = []
        new_ips, refreshed_ips, result = fetch_blocklist(session_mock, dummy_abuse_ipdb_source, cfg, seen, non_expiring_known_ips, expiring_known_ips, allowlist, stats, logger)
        assert new_ips == []
        assert result.success is False
        assert result.error_type == "fetch"
        assert result.error_exception is not None

    def test_confidence_params_passed(self, dummy_abuse_ipdb_source, logger, session_mock):
        """Confidence and limit are forwarded as query params."""
        cfg = self._make_config(min_confidence=75, limit=5000)
        resp = self._make_response(["1.2.3.4", "5.6.7.8"])
        resp.raise_for_status = Mock()
        resp.text = ""
        session_mock.get.return_value = resp

        seen = set()
        allowlist = Allowlist()
        stats = ImportStats()
        non_expiring_known_ips: list[str] = []
        expiring_known_ips: list[str] = []
        fetch_blocklist(session_mock, dummy_abuse_ipdb_source, cfg, seen, non_expiring_known_ips, expiring_known_ips, allowlist, stats, logger)

        call_kwargs = session_mock.get.call_args
        params = call_kwargs[1].get("params", {})
        assert params["confidenceMinimum"] == 75
        assert params["limit"] == 5000

    def test_excluded_ips_filtered(self, dummy_abuse_ipdb_source, logger, session_mock):
        """Well-known IPs like 1.1.1.1 are excluded."""
        cfg = self._make_config()
        resp = self._make_response(["1.2.3.4", "5.6.7.8"])
        resp.raise_for_status = Mock()
        resp.text = "1.1.1.1\n8.8.8.8\n1.2.3.4\n"
        session_mock.get.return_value = resp

        seen = set()
        allowlist = Allowlist()
        stats = ImportStats()
        non_expiring_known_ips: list[str] = []
        expiring_known_ips: list[str] = []
        new_ips, refreshed_ips, result = fetch_blocklist(session_mock, dummy_abuse_ipdb_source, cfg, seen, non_expiring_known_ips, expiring_known_ips, allowlist, stats, logger)
        assert "1.1.1.1" not in new_ips
        assert "8.8.8.8" not in new_ips
        assert "1.2.3.4" in new_ips


# ===========================================================================
# 11. Daemon mode signal handling
# ===========================================================================


class TestDaemonMode:
    def test_signal_handler_sets_shutdown(self, logger):
        """Receiving SIGTERM sets the shutdown flag causing daemon loop exit."""
        config = Config()
        config.interval = 1
        config.run_on_start = False
        config.heartbeat_interval = 0

        calls = []

        def fake_run_import(cfg, log):
            calls.append(1)
            return ImportStats()

        # We patch time.sleep to avoid actual waiting, and run_import to
        # avoid any network calls.  We also send SIGTERM after the first loop
        # iteration starts.
        sleep_calls = []

        def fake_sleep(secs):
            sleep_calls.append(secs)
            # Simulate signal arriving during sleep
            os.kill(os.getpid(), signal.SIGTERM)

        with patch.object(bi, "run_import", side_effect=fake_run_import), \
             patch("time.sleep", side_effect=fake_sleep):
            result = bi._run_daemon(config, logger)

        assert result == 0

    def test_run_on_start_false_skips_first_run(self, logger):
        """When run_on_start=False, first loop iteration skips run_import."""
        config = Config()
        config.interval = 5
        config.run_on_start = False
        config.heartbeat_interval = 0

        run_count = []

        def fake_run_import(cfg, log):
            run_count.append(1)
            return ImportStats()

        sleep_invocations = []

        def fake_sleep(secs):
            sleep_invocations.append(secs)
            os.kill(os.getpid(), signal.SIGTERM)

        with patch.object(bi, "run_import", side_effect=fake_run_import), \
             patch("time.sleep", side_effect=fake_sleep):
            bi._run_daemon(config, logger)

        # run_import should not have been called because run_on_start=False
        # and signal arrived during the first sleep
        assert len(run_count) == 0

    def test_heartbeat_loop_sends_heartbeat_until_stopped(self, logger):
        config = Config()
        config.heartbeat_interval = 60
        stop_event = threading.Event()
        lapi = Mock()
        lapi.can_write.return_value = True

        def fake_wait(seconds):
            assert seconds == 60
            stop_event.set()
            return True

        with patch.object(bi, "create_lapi_client_from_config", return_value=lapi), \
             patch.object(stop_event, "wait", side_effect=fake_wait):
            bi._run_heartbeat_loop(config, logger, stop_event)

        lapi.heartbeat.assert_called_once()

    def test_heartbeat_loop_disabled_by_zero_interval(self, logger):
        config = Config()
        config.heartbeat_interval = 0
        stop_event = threading.Event()

        with patch.object(bi, "create_lapi_client_from_config") as create_lapi:
            bi._run_heartbeat_loop(config, logger, stop_event)

        create_lapi.assert_not_called()


# ===========================================================================
# 12. MetricsCollector (conditional on prometheus_client availability)
# ===========================================================================


PROMETHEUS_AVAILABLE = bi.PROMETHEUS_AVAILABLE


@pytest.mark.skipif(not PROMETHEUS_AVAILABLE, reason="prometheus_client not installed")
class TestMetricsCollector:
    @pytest.fixture()
    def metrics(self, logger):
        from blocklist_import import MetricsCollector
        return MetricsCollector(pushgateway_url="localhost:9091", logger=logger)

    def test_record_source_success(self, metrics):
        metrics.record_source_success("TestSource", new_ip_count=100, refreshed_ip_count=20, duration=1.5)
        # If no exception raised, metric was recorded successfully

    def test_record_source_failure(self, metrics):
        exc = Exception("connection refused")
        metrics.record_source_failure("TestSource", error_type="fetch",
                                      exc=exc, duration=0.5)

    def test_record_parse_errors(self, metrics):
        errors = {"bad-token": 3, "another-bad": 1}
        metrics.record_parse_errors("TestSource", errors)

    def test_record_encoding_errors(self, metrics):
        metrics.record_encoding_errors(5)

    def test_update_aggregates(self, metrics):
        stats = ImportStats()
        stats.imported_ok = 500
        stats.new_ips = 200
        stats.sources_ok = 3
        stats.sources_failed = 1
        stats.existing_skipped = 50
        stats.duration_seconds = 10.0
        stats.encoding_errors = 2
        metrics.update_aggregates(stats, enabled_count=4)

    def test_push_returns_false_without_gateway(self, logger):
        """MetricsCollector.push() gracefully handles connection errors."""
        from blocklist_import import MetricsCollector
        m = MetricsCollector(pushgateway_url="localhost:9999", logger=logger)
        # push() will fail to connect but should not raise
        with patch("blocklist_import.push_to_gateway", side_effect=Exception("refused")), \
             patch("blocklist_import.delete_from_gateway", side_effect=Exception("refused")):
            result = m.push()
        assert result is False


@pytest.mark.skipif(PROMETHEUS_AVAILABLE, reason="Only when prometheus_client is missing")
class TestMetricsCollectorNoop:
    def test_noop_when_unavailable(self, logger):
        """MetricsCollector is a no-op when prometheus_client is not installed."""
        from blocklist_import import MetricsCollector
        m = MetricsCollector(logger=logger)
        # These should not raise even though prometheus is unavailable
        m.record_source_success("src", 10, 1.0, 10)
        m.record_encoding_errors(5)
        result = m.push()
        assert result is False


# ===========================================================================
# sanitize_error_message()
# ===========================================================================


class TestSanitizeErrorMessage:
    def test_connection_error(self):
        import requests
        exc = requests.ConnectionError("Failed to connect")
        assert sanitize_error_message(exc) == "connection_error"

    def test_timeout(self):
        import requests
        exc = requests.Timeout("timed out")
        assert sanitize_error_message(exc) == "timeout"

    def test_http_404(self):
        import requests
        exc = requests.HTTPError("404 Not Found")
        assert sanitize_error_message(exc) == "http_404"

    def test_http_429(self):
        import requests
        exc = requests.HTTPError("429 Too Many Requests")
        assert sanitize_error_message(exc) == "http_429"

    def test_value_error(self):
        exc = ValueError("bad value")
        result = sanitize_error_message(exc)
        assert result == "value_error"

    def test_unknown_exception_returns_class_name(self):
        class MyCustomError(Exception):
            pass
        exc = MyCustomError("custom")
        result = sanitize_error_message(exc)
        assert "MyCustomError" in result

    def test_result_truncated_at_64(self):
        class VeryLongExceptionNameThatExceedsSixtyFourCharactersDefinitely(Exception):
            pass
        exc = VeryLongExceptionNameThatExceedsSixtyFourCharactersDefinitely()
        result = sanitize_error_message(exc)
        assert len(result) <= 64


# ===========================================================================
# read_secret_file()
# ===========================================================================


class TestReadSecretFile:
    def test_single_line_plain_password(self, tmp_path):
        f = tmp_path / "secret"
        f.write_text("mysecretpassword\n")
        assert read_secret_file(str(f)) == "mysecretpassword"

    def test_crowdsec_yaml_format(self, tmp_path):
        f = tmp_path / "credentials.yaml"
        f.write_text("machine_id: mymachine\npassword: yamlsecret\n")
        assert read_secret_file(str(f)) == "yamlsecret"

    def test_multiline_fallback(self, tmp_path):
        f = tmp_path / "multi"
        f.write_text("line1\nline2\nline3\n")
        # No 'password:' prefix — returns joined content stripped
        result = read_secret_file(str(f))
        assert "line1" in result


# ===========================================================================
# Integration: Config -> Allowlist pipeline
# ===========================================================================


class TestConfigToAllowlistIntegration:
    def test_allowlist_built_from_config(self, clean_env):
        clean_env.setenv("ALLOWLIST", "1.2.3.4, 203.0.113.0/24")
        cfg = Config.from_env()
        al = build_allowlist(cfg)
        assert al.contains("1.2.3.4") is True
        assert al.contains("203.0.113.1") is True
        assert al.contains("5.6.7.8") is False


# ===========================================================================
# parse_duration()
# ===========================================================================


class TestParsing:
    def test_seconds_short(self):
        assert parse_duration("30s") == timedelta(seconds=30)

    def test_minutes_short(self):
        assert parse_duration("5m") == timedelta(minutes=5)

    def test_hours_short(self):
        assert parse_duration("2h") == timedelta(hours=2)

    def test_days_short(self):
        assert parse_duration("1d") == timedelta(days=1)


    # --- Single unit: long-form aliases ---

    @pytest.mark.parametrize("s", ["10sec", "10secs"])
    def test_seconds_long(self, s):
        assert parse_duration(s) == timedelta(seconds=10)

    @pytest.mark.parametrize("s", ["3mn", "3mns"])
    def test_minutes_long(self, s):
        assert parse_duration(s) == timedelta(minutes=3)

    @pytest.mark.parametrize("s", ["4hr", "4hrs"])
    def test_hours_long(self, s):
        assert parse_duration(s) == timedelta(hours=4)

    @pytest.mark.parametrize("s", ["2days"])
    def test_days_long(self, s):
        assert parse_duration(s) == timedelta(days=2)


    # --- Combinations ---

    def test_hours_and_minutes(self):
        assert parse_duration("1h30m") == timedelta(hours=1, minutes=30)

    def test_days_hours_minutes_seconds(self):
        assert parse_duration("1d2h3m4s") == timedelta(days=1, hours=2, minutes=3, seconds=4)

    def test_minutes_and_seconds(self):
        assert parse_duration("45m30s") == timedelta(minutes=45, seconds=30)

    def test_long_form_combination(self):
        assert parse_duration("2hrs30mns") == timedelta(hours=2, minutes=30)


    # --- Whitespace tolerance ---

    def test_spaces_between_value_and_unit(self):
        assert parse_duration("5 m") == timedelta(minutes=5)

    def test_spaces_between_components(self):
        assert parse_duration("1h 30m 15s") == timedelta(hours=1, minutes=30, seconds=15)


    # --- Floating point values ---

    def test_float_hours(self):
        assert parse_duration("1.5h") == timedelta(hours=1, minutes=30)

    def test_float_minutes(self):
        assert parse_duration("0.5m") == timedelta(seconds=30)

    def test_float_days(self):
        assert parse_duration("0.5d") == timedelta(hours=12)


    # --- Edge cases ---

    def test_zero_duration(self):
        assert parse_duration("0s") == timedelta(0)

    def test_empty_string_returns_zero(self):
        assert parse_duration("") == timedelta(0)

    def test_no_recognized_units_returns_zero(self):
        assert parse_duration("foobar") == timedelta(0)

    def test_large_value(self):
        assert parse_duration("999d") == timedelta(days=999)


# ---------------------------------------------------------------------------
# Regression tests for MAX_DECISIONS cap enforcement (issue #93)
# ---------------------------------------------------------------------------

class TestMaxDecisionsCap:
    """MAX_DECISIONS must be enforced even when existing decisions already
    meet or exceed the cap (and when CONSOLIDATE_ALERTS is enabled)."""

    def _make_config(self, max_decisions: int, consolidate_alerts: bool = False) -> Config:
        cfg = Config()
        cfg.machine_id = "testmachine"
        cfg.machine_password = "testpass"
        cfg.dry_run = False
        cfg.telemetry_enabled = False
        cfg.metrics_enabled = False
        cfg.heartbeat_interval = 0
        cfg.max_decisions = max_decisions
        cfg.consolidate_alerts = consolidate_alerts
        cfg.custom_block_lists = ["https://example.com/test-blocklist.txt"]
        return cfg

    def _make_lapi(self, existing_ips: int) -> MagicMock:
        lapi = MagicMock()
        lapi.health_check.return_value = True
        lapi.can_write.return_value = True
        lapi.get_existing_ips.return_value = [
            (f"10.0.0.{i}", timedelta(hours=24)) for i in range(1, existing_ips + 1)
        ]
        lapi.add_decisions.side_effect = lambda ips, **kw: (len(ips), 0)
        return lapi

    def _make_fetch_result(self, new_ips: int) -> FetchResult:
        return FetchResult(
            source=BlocklistSource(name="test", url="https://example.com/test-blocklist.txt"),
            success=True,
            new_unique_ip_count=new_ips,
            refreshed_unique_ip_count=0,
            duration=0.5,
            error_type="",
            error_exception=None,
            parse_errors={},
        )

    def _patch_deps(self, lapi: MagicMock, new_ips: list[str]):
        patchers = [
            patch.object(bi, "create_http_session", return_value=MagicMock()),
            patch.object(bi, "build_allowlist", return_value=MagicMock()),
            patch.object(bi, "get_metrics", return_value=None),
            patch.object(bi, "create_lapi_client_from_config", return_value=lapi),
            patch.object(
                bi,
                "fetch_blocklist",
                return_value=(new_ips, [], self._make_fetch_result(len(new_ips))),
            ),
            patch.object(bi, "send_telemetry"),
            patch.object(bi, "send_webhook"),
        ]
        return patchers

    def test_budget_exhausted_imports_nothing(self):
        """Existing decisions >= MAX_DECISIONS: no new decisions imported,
        even when the blocklist has fresh IPs."""
        lapi = self._make_lapi(existing_ips=30000)
        cfg = self._make_config(max_decisions=30000)
        patchers = self._patch_deps(lapi, ["192.0.2.1", "192.0.2.2"])
        for p in patchers:
            p.start()
        try:
            logger = logging.getLogger("test_max_decisions")
            stats = bi.run_import(cfg, logger)
            assert stats.new_ips == 0
            assert stats.imported_ok == 0
            lapi.add_decisions.assert_not_called()
        finally:
            for p in patchers:
                p.stop()

    def test_budget_exhausted_consolidated_imports_nothing(self):
        """CONSOLIDATE_ALERTS must not bypass the MAX_DECISIONS cap."""
        lapi = self._make_lapi(existing_ips=30000)
        cfg = self._make_config(max_decisions=30000, consolidate_alerts=True)
        patchers = self._patch_deps(lapi, ["192.0.2.1", "192.0.2.2"])
        for p in patchers:
            p.start()
        try:
            logger = logging.getLogger("test_max_decisions_consolidated")
            stats = bi.run_import(cfg, logger)
            assert stats.new_ips == 0
            assert stats.imported_ok == 0
            lapi.add_decisions.assert_not_called()
        finally:
            for p in patchers:
                p.stop()

    def test_partial_budget_respected(self):
        """When budget > 0, only the remaining budget is imported."""
        lapi = self._make_lapi(existing_ips=29999)
        cfg = self._make_config(max_decisions=30000)
        new_ips = [f"192.0.2.{i}" for i in range(1, 11)]  # 10 fresh IPs, budget = 1
        patchers = self._patch_deps(lapi, new_ips)
        for p in patchers:
            p.start()
        try:
            logger = logging.getLogger("test_partial_budget")
            stats = bi.run_import(cfg, logger)
            assert stats.new_ips == 1
            assert stats.imported_ok == 1
            lapi.add_decisions.assert_called_once()
            sent = lapi.add_decisions.call_args.kwargs.get("ips") or lapi.add_decisions.call_args.args[0]
            assert len(sent) == 1
        finally:
            for p in patchers:
                p.stop()


# ===========================================================================
# 13. PRESET= feed presets (v3.9)
# ===========================================================================


class TestPresets:
    def test_embedded_enables_only_high_confidence(self, clean_env, monkeypatch):
        monkeypatch.setenv("PRESET", "embedded")
        cfg = Config.from_env()
        assert cfg.preset == "embedded"
        # the high-confidence set
        assert cfg.enable_spamhaus is True
        assert cfg.enable_abuse_ch is True
        assert cfg.enable_emerging_threats is True
        assert cfg.enable_ipsum is True
        # everything else off
        assert cfg.enable_vxvault is False
        assert cfg.enable_blocklist_de is False
        assert cfg.enable_tor is False
        assert cfg.enable_dshield is False
        assert cfg.enable_firehol_level1 is False
        assert cfg.enable_netapi is False

    def test_server_disables_fp_prone_feeds(self, clean_env, monkeypatch):
        monkeypatch.setenv("PRESET", "server")
        cfg = Config.from_env()
        # off: FP history (#26/#38), 30-day aggregate, Tor policy
        assert cfg.enable_firehol_level3 is False
        assert cfg.enable_vxvault is False
        assert cfg.enable_tor is False
        # the rest stays on
        assert cfg.enable_ipsum is True
        assert cfg.enable_blocklist_de is True
        assert cfg.enable_firehol_level1 is True
        assert cfg.enable_firehol_level2 is True
        assert cfg.enable_netapi is False

    def test_max_keeps_legacy_all_on(self, clean_env, monkeypatch):
        monkeypatch.setenv("PRESET", "max")
        cfg = Config.from_env()
        assert cfg.enable_vxvault is True
        assert cfg.enable_tor is True
        assert cfg.enable_firehol_level3 is True

    def test_explicit_enable_overrides_preset(self, clean_env, monkeypatch):
        monkeypatch.setenv("PRESET", "embedded")
        monkeypatch.setenv("ENABLE_VXVAULT", "true")
        monkeypatch.setenv("ENABLE_SPAMHAUS", "false")
        cfg = Config.from_env()
        assert cfg.enable_vxvault is True
        assert cfg.enable_spamhaus is False

    def test_preset_takes_precedence_over_blocklists_opt_in(self, clean_env, monkeypatch):
        monkeypatch.setenv("PRESET", "server")
        monkeypatch.setenv("BLOCKLISTS_OPT_IN", "true")
        cfg = Config.from_env()
        # the preset decides defaults even though opt-in would disable all
        assert cfg.enable_blocklist_de is True
        assert cfg.enable_vxvault is False

    def test_firehol_master_overrides_preset_levels(self, clean_env, monkeypatch):
        monkeypatch.setenv("PRESET", "server")
        monkeypatch.setenv("ENABLE_FIREHOL", "true")
        cfg = Config.from_env()
        assert cfg.enable_firehol_level3 is True

    def test_firehol_master_false_overrides_preset_levels(self, clean_env, monkeypatch):
        monkeypatch.setenv("PRESET", "server")
        monkeypatch.setenv("ENABLE_FIREHOL", "false")
        cfg = Config.from_env()
        assert cfg.enable_firehol_level1 is False
        assert cfg.enable_firehol_level2 is False

    def test_invalid_preset_rejected(self, clean_env, monkeypatch):
        monkeypatch.setenv("PRESET", "bogus")
        with pytest.raises(EnvValidationError):
            Config.from_env()

    def test_preset_case_insensitive(self, clean_env, monkeypatch):
        monkeypatch.setenv("PRESET", "Embedded")
        cfg = Config.from_env()
        assert cfg.preset == "embedded"
        assert cfg.enable_spamhaus is True

    def test_no_preset_keeps_legacy_defaults(self, clean_env):
        cfg = Config.from_env()
        assert cfg.preset == ""
        assert cfg.enable_ipsum is True
        assert cfg.enable_vxvault is True


class TestPresetMaxDecisions:
    """The embedded preset exists for the #21 crash, so it also caps
    decisions by default; an explicit MAX_DECISIONS always wins."""

    def test_embedded_caps_decisions_by_default(self, clean_env, monkeypatch):
        monkeypatch.setenv("PRESET", "embedded")
        cfg = Config.from_env()
        assert cfg.max_decisions == 15000

    def test_explicit_max_decisions_overrides_embedded(self, clean_env, monkeypatch):
        monkeypatch.setenv("PRESET", "embedded")
        monkeypatch.setenv("MAX_DECISIONS", "8000")
        cfg = Config.from_env()
        assert cfg.max_decisions == 8000

    def test_explicit_zero_means_unlimited_under_embedded(self, clean_env, monkeypatch):
        monkeypatch.setenv("PRESET", "embedded")
        monkeypatch.setenv("MAX_DECISIONS", "0")
        cfg = Config.from_env()
        assert cfg.max_decisions == 0

    def test_empty_max_decisions_uses_preset_default(self, clean_env, monkeypatch):
        monkeypatch.setenv("PRESET", "embedded")
        monkeypatch.setenv("MAX_DECISIONS", "")
        cfg = Config.from_env()
        assert cfg.max_decisions == 15000

    @pytest.mark.parametrize("preset", ["server", "max", ""])
    def test_other_presets_stay_unlimited(self, clean_env, monkeypatch, preset):
        if preset:
            monkeypatch.setenv("PRESET", preset)
        cfg = Config.from_env()
        assert cfg.max_decisions == 0


class TestPresetHelpers:
    def test_presets_for_key(self):
        assert bi.presets_for_key("enable_spamhaus") == ["embedded", "server", "max"]
        assert bi.presets_for_key("enable_vxvault") == ["max"]
        assert bi.presets_for_key("enable_tor") == ["max"]

    def test_preset_feed_default_unknown_key(self):
        # unknown future feeds: conservative under embedded, on elsewhere
        assert bi.preset_feed_default("embedded", "enable_future_feed") is False
        assert bi.preset_feed_default("server", "enable_future_feed") is True
        assert bi.preset_feed_default("max", "enable_future_feed") is True


# ===========================================================================
# 13b. Data-Shield IPv4: explicit opt-in feed (discussion #76)
# ===========================================================================


class TestDataShieldOptIn:
    """Data-Shield IPv4 is disabled by default everywhere; only an explicit
    ENABLE_DATA_SHIELD=true turns it on."""

    def test_source_registered(self):
        matches = [s for s in bi.BLOCKLIST_SOURCES if s.name == "Data-Shield IPv4"]
        assert len(matches) == 1
        src = matches[0]
        assert src.enabled_key == "enable_data_shield"
        assert src.url == (
            "https://raw.githubusercontent.com/duggytuxy/"
            "Data-Shield_IPv4_Blocklist/main/prod_data-shield_ipv4_blocklist.txt"
        )
        assert src.license == "GPL-3.0-only"
        assert "ENABLE_DATA_SHIELD" in VALID_ENABLE_VARS

    def test_off_under_legacy_default(self, clean_env):
        cfg = Config.from_env()
        assert cfg.enable_data_shield is False

    def test_off_under_opt_in_mode(self, clean_env, monkeypatch):
        monkeypatch.setenv("BLOCKLISTS_OPT_IN", "true")
        cfg = Config.from_env()
        assert cfg.enable_data_shield is False

    @pytest.mark.parametrize("preset", ["embedded", "server", "max"])
    def test_off_under_every_preset(self, clean_env, monkeypatch, preset):
        monkeypatch.setenv("PRESET", preset)
        cfg = Config.from_env()
        assert cfg.enable_data_shield is False

    def test_explicit_enable_turns_on_legacy(self, clean_env, monkeypatch):
        monkeypatch.setenv("ENABLE_DATA_SHIELD", "true")
        cfg = Config.from_env()
        assert cfg.enable_data_shield is True

    def test_explicit_enable_turns_on_under_preset(self, clean_env, monkeypatch):
        monkeypatch.setenv("PRESET", "embedded")
        monkeypatch.setenv("ENABLE_DATA_SHIELD", "true")
        cfg = Config.from_env()
        assert cfg.enable_data_shield is True

    def test_explicit_false_stays_off_under_max(self, clean_env, monkeypatch):
        monkeypatch.setenv("PRESET", "max")
        monkeypatch.setenv("ENABLE_DATA_SHIELD", "false")
        cfg = Config.from_env()
        assert cfg.enable_data_shield is False

    def test_no_preset_membership(self):
        assert bi.presets_for_key("enable_data_shield") == []

    def test_confidence_default(self):
        assert bi.feed_slug("Data-Shield IPv4") == "data-shield-ipv4"
        assert bi.feed_confidence("Data-Shield IPv4") == 65
        assert bi.feed_confidence(
            "Data-Shield IPv4", {"data-shield-ipv4": 80}
        ) == 80


# ===========================================================================
# 14. Opt-in deprecation warning (v3.9, ahead of the v4.0 defaults flip)
# ===========================================================================


class TestOptInDeprecation:
    def test_flag_set_when_neither_configured(self, clean_env):
        cfg = Config.from_env()
        assert cfg.opt_in_deprecation is True

    def test_flag_clear_with_opt_in_set(self, clean_env, monkeypatch):
        monkeypatch.setenv("BLOCKLISTS_OPT_IN", "false")
        cfg = Config.from_env()
        assert cfg.opt_in_deprecation is False

    def test_flag_clear_with_preset_set(self, clean_env, monkeypatch):
        monkeypatch.setenv("PRESET", "server")
        cfg = Config.from_env()
        assert cfg.opt_in_deprecation is False

    def test_warning_logged_when_implicit(self, clean_env, caplog):
        cfg = Config.from_env()
        with caplog.at_level(logging.WARNING, logger="blocklist-import"):
            bi.warn_opt_in_deprecation(cfg, logging.getLogger("blocklist-import"))
        assert "DEPRECATION" in caplog.text
        assert "PRESET=max" in caplog.text

    def test_no_warning_when_configured(self, clean_env, monkeypatch, caplog):
        monkeypatch.setenv("PRESET", "max")
        cfg = Config.from_env()
        with caplog.at_level(logging.WARNING, logger="blocklist-import"):
            bi.warn_opt_in_deprecation(cfg, logging.getLogger("blocklist-import"))
        assert "DEPRECATION" not in caplog.text


class TestWebhookDeprecation:
    def test_generic_includes_deprecation(self):
        payload = _format_generic_webhook(ImportStats(), "DEPRECATION: test")
        assert payload["deprecation"] == "DEPRECATION: test"

    def test_generic_omits_deprecation_by_default(self):
        payload = _format_generic_webhook(ImportStats())
        assert "deprecation" not in payload

    def test_slack_includes_deprecation(self):
        payload = _format_slack_webhook(ImportStats(), "DEPRECATION: test")
        assert "DEPRECATION: test" in payload["text"]

    def test_discord_includes_deprecation(self):
        payload = _format_discord_webhook(ImportStats(), "DEPRECATION: test")
        fields = payload["embeds"][0]["fields"]
        assert any(f["name"] == "Deprecation warning" and "DEPRECATION: test" in f["value"]
                   for f in fields)


# ===========================================================================
# 15. Feed health: HTTP status + entry counts (v3.9)
# ===========================================================================


class TestFeedHealth:
    def test_success_captures_http_status_and_entry_count(self, dummy_source, logger, session_mock):
        resp = Mock()
        resp.status_code = 200
        resp.raise_for_status = Mock()
        resp.iter_lines.return_value = [b"1.2.3.4", b"5.6.7.8"]
        session_mock.get.return_value = resp
        new_ips, refreshed_ips, result = fetch_blocklist(
            session_mock, dummy_source, Config(), set(), [], [], Allowlist(), ImportStats(), logger)
        assert result.success is True
        assert result.http_status == 200
        assert result.entry_count == 2

    def test_http_error_captures_status_code(self, dummy_source, logger, session_mock):
        import requests
        err = requests.HTTPError("404 Not Found")
        err.response = Mock(status_code=404)
        session_mock.get.side_effect = err
        new_ips, refreshed_ips, result = fetch_blocklist(
            session_mock, dummy_source, Config(), set(), [], [], Allowlist(), ImportStats(), logger)
        assert result.success is False
        assert result.http_status == 404

    def test_transport_error_has_no_status(self, dummy_source, logger, session_mock):
        import requests
        session_mock.get.side_effect = requests.ConnectionError("refused")
        new_ips, refreshed_ips, result = fetch_blocklist(
            session_mock, dummy_source, Config(), set(), [], [], Allowlist(), ImportStats(), logger)
        assert result.success is False
        assert result.http_status is None
        assert result.entry_count == 0


@pytest.mark.skipif(not PROMETHEUS_AVAILABLE, reason="prometheus_client not installed")
class TestFeedHealthMetrics:
    @pytest.fixture()
    def metrics(self, logger):
        from blocklist_import import MetricsCollector
        return MetricsCollector(pushgateway_url="localhost:9091", logger=logger)

    def test_success_sets_health_gauges(self, metrics):
        metrics.record_source_success(
            "Src", new_ip_count=5, refreshed_ip_count=2, duration=1.0,
            http_status=200, entry_count=42)
        assert metrics.source_last_success_timestamp.labels(source="Src")._value.get() > 0
        assert metrics.source_entries.labels(source="Src")._value.get() == 42
        assert metrics.source_unique_contribution.labels(source="Src")._value.get() == 5
        assert metrics.source_http_status.labels(source="Src")._value.get() == 200

    def test_preset_source_marks_no_http_request(self, metrics):
        metrics.record_source_success("Src", new_ip_count=1, refreshed_ip_count=0,
                                      duration=0.1, http_status=None, entry_count=4)
        assert metrics.source_http_status.labels(source="Src")._value.get() == -1

    def test_failure_sets_health_gauges(self, metrics):
        metrics.record_source_failure("Src", error_type="fetch",
                                      exc=Exception("boom"), duration=0.5,
                                      http_status=503)
        assert metrics.source_status.labels(source="Src")._value.get() == 0
        assert metrics.source_http_status.labels(source="Src")._value.get() == 503
        assert metrics.source_entries.labels(source="Src")._value.get() == 0
        assert metrics.source_unique_contribution.labels(source="Src")._value.get() == 0

    def test_transport_failure_status_is_zero(self, metrics):
        metrics.record_source_failure("Src", error_type="fetch",
                                      exc=Exception("boom"), duration=0.5)
        assert metrics.source_http_status.labels(source="Src")._value.get() == 0


# ===========================================================================
# 13c. Avastel proxy bot IPs: explicit opt-in feed (issue #114)
# ===========================================================================


class TestAvastelOptIn:
    """Avastel proxy bot IPs is disabled by default everywhere; only an
    explicit ENABLE_AVASTEL=true turns it on."""

    def _source(self):
        matches = [s for s in bi.BLOCKLIST_SOURCES if s.name == "Avastel proxy bot IPs"]
        assert len(matches) == 1
        return matches[0]

    def test_source_registered(self):
        src = self._source()
        assert src.enabled_key == "enable_avastel"
        assert src.url == (
            "https://raw.githubusercontent.com/antoinevastel/"
            "avastel-bot-ips-lists/master/avastel-proxy-bot-ips-blocklist-8days.txt"
        )
        assert src.license == "MIT"
        assert src.extract_field == 0
        assert src.field_separator == ";"
        assert src.line_filter is bi.avastel_line_keep
        assert "ENABLE_AVASTEL" in VALID_ENABLE_VARS

    def test_off_under_legacy_default(self, clean_env):
        cfg = Config.from_env()
        assert cfg.enable_avastel is False

    def test_off_under_opt_in_mode(self, clean_env, monkeypatch):
        monkeypatch.setenv("BLOCKLISTS_OPT_IN", "true")
        cfg = Config.from_env()
        assert cfg.enable_avastel is False

    @pytest.mark.parametrize("preset", ["embedded", "server", "max"])
    def test_off_under_every_preset(self, clean_env, monkeypatch, preset):
        monkeypatch.setenv("PRESET", preset)
        cfg = Config.from_env()
        assert cfg.enable_avastel is False

    def test_explicit_enable_turns_on_legacy(self, clean_env, monkeypatch):
        monkeypatch.setenv("ENABLE_AVASTEL", "true")
        cfg = Config.from_env()
        assert cfg.enable_avastel is True

    def test_explicit_enable_turns_on_under_preset(self, clean_env, monkeypatch):
        monkeypatch.setenv("PRESET", "embedded")
        monkeypatch.setenv("ENABLE_AVASTEL", "true")
        cfg = Config.from_env()
        assert cfg.enable_avastel is True

    def test_explicit_false_stays_off_under_max(self, clean_env, monkeypatch):
        monkeypatch.setenv("PRESET", "max")
        monkeypatch.setenv("ENABLE_AVASTEL", "false")
        cfg = Config.from_env()
        assert cfg.enable_avastel is False

    def test_no_preset_membership(self):
        assert bi.presets_for_key("enable_avastel") == []

    def test_confidence_default(self):
        assert bi.feed_slug("Avastel proxy bot IPs") == "avastel-proxy-bot-ips"
        assert bi.feed_confidence("Avastel proxy bot IPs") == 50
        assert bi.feed_confidence(
            "Avastel proxy bot IPs", {"avastel-proxy-bot-ips": 80}
        ) == 80

    def test_only_blocking_tier_rows_imported(self):
        """The provider marks confidence 1.0 as appropriate for blocking and
        lower scores as mixed traffic; only 1.0 rows may pass the filter."""
        src = self._source()
        errors = {}
        out = []
        for line in [
            "# Avastel 8 day proxy bots IPs blocklist",
            "# Last update: 2026-10-28 01:01:11.195687",
            "",
            "ip_address;autonomous_system;confidence",
            "85.209.217.0/24;Datacamp Limited;1.0",
            "203.0.113.0/24;Example ISP;0.95",
            "198.51.100.0/24;Example ISP;0.5",
            "192.0.2.0/24;Example ISP;not-a-score",
        ]:
            out.extend(bi.extract_ips_from_line(line, errors, src))
        assert "85.209.217.0/24" in out
        assert not any("203.0.113" in o for o in out)
        assert not any("198.51.100" in o for o in out)
        assert not any("192.0.2" in o for o in out)
        assert not any("ip_address" in o for o in out)

    def test_line_filter_edge_cases(self):
        assert bi.avastel_line_keep("1.2.3.0/24;Some AS;1.0") is True
        assert bi.avastel_line_keep("1.2.3.0/24;Some AS;1.5") is True
        assert bi.avastel_line_keep("1.2.3.0/24;Some AS;0.99") is False
        assert bi.avastel_line_keep("1.2.3.0/24;Some AS;abc") is False
        assert bi.avastel_line_keep("1.2.3.0/24") is False
        assert bi.avastel_line_keep("") is False


# ===========================================================================
# 13d. OffSeq Mirage: explicit opt-in feed (issue #130)
# ===========================================================================


class TestOffSeqMirageOptIn:
    """OffSeq Mirage is disabled by default everywhere; only an explicit
    ENABLE_OFFSEQ_MIRAGE=true turns it on."""

    def _source(self):
        matches = [s for s in bi.BLOCKLIST_SOURCES if s.name == "OffSeq Mirage"]
        assert len(matches) == 1
        return matches[0]

    def test_source_registered(self):
        src = self._source()
        assert src.enabled_key == "enable_offseq_mirage"
        assert src.url == "https://feeds.offseq.com/mirage-feed/latest/ipv4-7d.txt"
        assert src.license == "CC-BY-4.0"
        assert src.attribution_required is True
        assert "ENABLE_OFFSEQ_MIRAGE" in VALID_ENABLE_VARS

    def test_off_under_legacy_default(self, clean_env):
        assert Config.from_env().enable_offseq_mirage is False

    def test_off_under_opt_in_mode(self, clean_env, monkeypatch):
        monkeypatch.setenv("BLOCKLISTS_OPT_IN", "true")
        assert Config.from_env().enable_offseq_mirage is False

    @pytest.mark.parametrize("preset", ["embedded", "server", "max"])
    def test_off_under_every_preset(self, clean_env, monkeypatch, preset):
        monkeypatch.setenv("PRESET", preset)
        assert Config.from_env().enable_offseq_mirage is False

    def test_explicit_enable_turns_on(self, clean_env, monkeypatch):
        monkeypatch.setenv("PRESET", "embedded")
        monkeypatch.setenv("ENABLE_OFFSEQ_MIRAGE", "true")
        assert Config.from_env().enable_offseq_mirage is True

    def test_no_preset_membership(self):
        assert bi.presets_for_key("enable_offseq_mirage") == []

    def test_confidence_default(self):
        assert bi.feed_slug("OffSeq Mirage") == "offseq-mirage"
        assert bi.feed_confidence("OffSeq Mirage") == 65

    def test_plain_list_parsed(self):
        src = self._source()
        errors = {}
        out = []
        for line in ["2.57.121.25", "", "198.51.100.7"]:
            out.extend(bi.extract_ips_from_line(line, errors, src))
        assert out == ["2.57.121.25", "198.51.100.7"]


# ===========================================================================
# 16. Zero-feed guardrail + FAIL_ON_DEAD_FEED (v3.9)
# ===========================================================================


class TestZeroFeedGuardrail:
    def _disable_all_feeds(self, monkeypatch):
        for source in bi.BLOCKLIST_SOURCES:
            if source.enabled_key:
                monkeypatch.setenv(source.enabled_key.upper(), "false")

    def test_zero_enabled_feeds_refused(self, clean_env, monkeypatch, logger):
        self._disable_all_feeds(monkeypatch)
        monkeypatch.setenv("DRY_RUN", "true")
        cfg = Config.from_env()
        stats = bi.run_import(cfg, logger)
        assert stats.fatal_no_feeds is True
        assert stats.sources_ok == 0

    def test_zero_enabled_feeds_exit_nonzero(self, clean_env, monkeypatch, logger):
        self._disable_all_feeds(monkeypatch)
        monkeypatch.setenv("DRY_RUN", "true")
        cfg = Config.from_env()
        assert bi._run_once(cfg, logger) == 1

    def test_custom_blocklists_still_count_as_feeds(self, clean_env, monkeypatch, logger):
        self._disable_all_feeds(monkeypatch)
        monkeypatch.setenv("DRY_RUN", "true")
        monkeypatch.setenv("CUSTOM_BLOCKLISTS", "http://example.com/list.txt")
        cfg = Config.from_env()
        with patch("blocklist_import.fetch_blocklist") as mock_fetch:
            mock_fetch.return_value = ([], [], FetchResult(source=BlocklistSource(name="custom"),
                                                           success=True))
            stats = bi.run_import(cfg, logger)
        assert stats.fatal_no_feeds is False


class TestFailOnDeadFeed:
    def test_exit_nonzero_when_feed_failed(self, monkeypatch, logger):
        cfg = Config(fail_on_dead_feed=True)
        stats = ImportStats()
        stats.sources_ok = 2
        stats.sources_failed = 1
        stats.imported_ok = 10
        monkeypatch.setattr(bi, "run_import", lambda c, l: stats)
        assert bi._run_once(cfg, logger) == 1

    def test_exit_zero_when_flag_off(self, monkeypatch, logger):
        cfg = Config(fail_on_dead_feed=False)
        stats = ImportStats()
        stats.sources_ok = 2
        stats.sources_failed = 1
        stats.imported_ok = 10
        monkeypatch.setattr(bi, "run_import", lambda c, l: stats)
        assert bi._run_once(cfg, logger) == 0

    def test_exit_zero_when_no_failures(self, monkeypatch, logger):
        cfg = Config(fail_on_dead_feed=True)
        stats = ImportStats()
        stats.sources_ok = 3
        stats.sources_failed = 0
        stats.imported_ok = 10
        monkeypatch.setattr(bi, "run_import", lambda c, l: stats)
        assert bi._run_once(cfg, logger) == 0


# ===========================================================================
# 17. Per-feed license metadata (v3.9)
# ===========================================================================


class TestLicenseMetadata:
    def test_every_source_declares_license_fields(self):
        for source in bi.BLOCKLIST_SOURCES:
            assert isinstance(source.license, str) and source.license and source.license != "unknown"
            assert source.attribution_required in (True, False, None)
            assert source.commercial_ok in (True, False, None)

    def test_spamhaus_drop_metadata_matches_owning_terms(self):
        # Source: https://www.spamhaus.org/blocklists/drop-fair-use-policy/
        # The Terms grant free use subject to conditions, no IP license, and
        # prohibit the Spamhaus name in marketing/commercial materials - so
        # no blanket commercial_ok=True and no attribution requirement.
        spamhaus = next(s for s in bi.BLOCKLIST_SOURCES if s.name == "Spamhaus DROP")
        assert spamhaus.commercial_ok is not True
        assert spamhaus.attribution_required is not True
        assert "drop-fair-use-policy" in spamhaus.license_note

    def test_restricted_feeds_flagged_not_commercial_ok(self):
        by_name = {}
        for s in bi.BLOCKLIST_SOURCES:
            by_name.setdefault(s.name, s)
        # feeds with explicit commercial restrictions must not read as OK
        assert by_name["Binary Defense"].commercial_ok is False
        assert by_name["DShield"].commercial_ok is False

    def test_list_sources_shows_license_and_presets(self, clean_env, caplog):
        log = logging.getLogger("blocklist-import")
        with caplog.at_level(logging.INFO, logger="blocklist-import"):
            bi.list_blocklist_sources(log)
        assert "commercial_ok" in caplog.text
        assert "attribution_required" in caplog.text
        assert "Spamhaus DROP Terms of Use" in caplog.text
        assert "presets: embedded" in caplog.text


# =============================================================================
# Structured scenario names (feed + confidence)
# ===========================================================================


class TestConfidenceTiers:
    """Default confidence values must stay inside the maintainer-reviewed
    tiers (docs/scenario-format.md). The numbers are judgment calls; these
    tests pin the agreed tiers, not a measurement."""

    def test_tor_exits_in_20_30(self):
        for slug in ("tor-exit-nodes", "tor-dan-me-uk", "tor-ipv6-internetdata"):
            assert 20 <= bi.FEED_CONFIDENCE_DEFAULTS[slug] <= 30

    def test_curated_c2_in_90_95(self):
        for slug in ("spamhaus-drop", "feodo-tracker", "abuseipdb", "abuseipdb-api"):
            assert 90 <= bi.FEED_CONFIDENCE_DEFAULTS[slug] <= 95

    def test_urlhaus_retired_no_source_or_confidence_remains(self):
        """URLhaus bulk downloads return HTTP 410 (abuse.ch retired them);
        no source, confidence entry, or abuse.ch URL may remain (#126)."""
        for s in bi.BLOCKLIST_SOURCES:
            assert "urlhaus" not in s.name.lower()
            assert s.url is None or "urlhaus.abuse.ch" not in s.url
        assert "urlhaus" not in bi.FEED_CONFIDENCE_DEFAULTS

    def test_high_signal_reports_in_70_85(self):
        for slug in ("firehol-level1", "emerging-threats", "ci-army", "dshield", "dshield-top-attackers"):
            assert 70 <= bi.FEED_CONFIDENCE_DEFAULTS[slug] <= 85

    def test_automated_reports_and_scanners_in_50_65(self):
        for slug in ("blocklist-de-all", "blocklist-de-ssh", "blocklist-de-apache",
                     "blocklist-de-mail", "ipsum", "shodan-scanners",
                     "maltrail-scanners", "static-scanner-ips-censys"):
            assert 50 <= bi.FEED_CONFIDENCE_DEFAULTS[slug] <= 65

    def test_noisy_lists_in_20_40(self):
        for slug in ("firehol-level3", "stopforumspam", "vxvault"):
            assert 20 <= bi.FEED_CONFIDENCE_DEFAULTS[slug] <= 40


class TestStructuredDedupAndConsolidation:
    """Structured mode: an IP listed by several feeds gets the HIGHEST
    confidence among them, and CONSOLIDATE_ALERTS consolidates per feed."""

    def _make_config(self, consolidate: bool = False) -> Config:
        cfg = Config()
        cfg.machine_id = "testmachine"
        cfg.machine_password = "testpass"
        cfg.dry_run = False
        cfg.telemetry_enabled = False
        cfg.metrics_enabled = False
        cfg.heartbeat_interval = 0
        cfg.scenario_format = "structured"
        cfg.consolidate_alerts = consolidate
        cfg.feed_confidence = {"lowfeed": 40, "highfeed": 90}
        return cfg

    def _patch_sources(self, monkeypatch):
        # LowFeed is defined first; both feeds list 192.0.2.1.
        low = BlocklistSource(name="LowFeed", preset_values=["192.0.2.1", "192.0.2.2"])
        high = BlocklistSource(name="HighFeed", preset_values=["192.0.2.1", "192.0.2.3"])
        monkeypatch.setattr(bi, "BLOCKLIST_SOURCES", [low, high])

    def _make_lapi(self):
        lapi = MagicMock()
        lapi.health_check.return_value = True
        lapi.can_write.return_value = True
        lapi.get_existing_ips.return_value = []
        lapi.add_decisions.side_effect = lambda ips, **kw: (len(ips), 0)
        return lapi

    def _run(self, cfg, lapi, monkeypatch):
        monkeypatch.setattr(bi, "create_http_session", lambda *a, **kw: MagicMock())
        monkeypatch.setattr(bi, "build_allowlist", lambda *a, **kw: Allowlist())
        monkeypatch.setattr(bi, "get_metrics", lambda *a, **kw: None)
        monkeypatch.setattr(bi, "create_lapi_client_from_config", lambda *a, **kw: lapi)
        monkeypatch.setattr(bi, "send_telemetry", lambda *a, **kw: None)
        monkeypatch.setattr(bi, "send_webhook", lambda *a, **kw: None)
        logger = logging.getLogger("test_structured_dedup")
        return bi.run_import(cfg, logger)

    def _calls(self, lapi):
        return [
            {"ips": c.kwargs["ips"], "scenario": c.kwargs["scenario"]}
            for c in lapi.add_decisions.call_args_list
        ]

    @pytest.mark.parametrize("consolidate", [False, True])
    def test_cidr_covers_hosts_in_either_order_and_later_feeds(self, monkeypatch, consolidate):
        cfg = self._make_config(consolidate)
        high = BlocklistSource(name="HighFeed", preset_values=[
            "5.6.7.1", "5.6.7.0/25", "5.6.7.127", "5.6.7.128",
            "2001:db8::/64", "2001:db8::1", "2001:db8:0:1::1",
        ])
        low = BlocklistSource(name="LowFeed", preset_values=["5.6.7.2", "2001:db8::2", "9.8.7.6"])
        monkeypatch.setattr(bi, "BLOCKLIST_SOURCES", [low, high])
        lapi = self._make_lapi()
        stats = self._run(cfg, lapi, monkeypatch)

        assert self._calls(lapi) == [
            {"ips": ["5.6.7.0/25", "5.6.7.128", "2001:db8::/64", "2001:db8:0:1::1"],
             "scenario": "external/blocklist-import/highfeed/c90"},
            {"ips": ["9.8.7.6"], "scenario": "external/blocklist-import/lowfeed/c40"},
        ]
        assert stats.total_ips == stats.new_ips == stats.imported_ok == 5

    @pytest.mark.parametrize("reverse", [False, True])
    def test_only_strict_supernets_cover_subnets(self, reverse):
        values = [
            "5.6.7.0/26", "5.6.7.64/26", "5.6.7.0/25", "5.6.7.127/32",
            "5.6.7.128/26", "5.6.7.192/26",
            "2001:db8::/64", "2001:db8::/80", "2001:db8::1/128", "2001:db8:0:1::/64",
        ]
        if reverse:
            values.reverse()
        # The adjacent /26s outside the /25 must stay separate.
        retained = {"5.6.7.0/25", "5.6.7.128/26", "5.6.7.192/26", "2001:db8::/64", "2001:db8:0:1::/64"}
        new, refreshed = bi._NetworkCoverage().filter_feed(values, [], None)
        assert new == [value for value in values if value in retained]
        assert refreshed == []

    def test_subnet_coverage_preserves_feed_priority(self, monkeypatch):
        high = BlocklistSource(name="HighFeed", preset_values=["5.6.7.0/25", "2001:db8::/64"])
        low = BlocklistSource(name="LowFeed", preset_values=["5.6.7.0/24", "2001:db8::/80"])
        monkeypatch.setattr(bi, "BLOCKLIST_SOURCES", [low, high])
        lapi = self._make_lapi()
        stats = self._run(self._make_config(True), lapi, monkeypatch)
        assert self._calls(lapi) == [
            {"ips": ["5.6.7.0/25", "2001:db8::/64"], "scenario": "external/blocklist-import/highfeed/c90"},
            {"ips": ["5.6.7.0/24"], "scenario": "external/blocklist-import/lowfeed/c40"},
        ]
        assert stats.total_ips == stats.imported_ok == 3

    def test_refreshing_supernet_must_fit_budget_to_cover_subnet(self):
        new = ["5.6.7.128/25"]
        refreshed = ["5.6.7.0/24", "9.8.7.0/24"]
        assert bi._NetworkCoverage().filter_feed(new, refreshed, 1) == (new, refreshed)
        assert bi._NetworkCoverage().filter_feed(new, refreshed, 2) == ([], refreshed)

    @pytest.mark.parametrize("budget,expected", [
        (1, ["5.6.7.1"]),
        (2, ["5.6.7.0/24", "9.8.7.6"]),
    ])
    def test_covering_cidr_must_fit_budget(self, monkeypatch, budget, expected):
        cfg = self._make_config()
        cfg.max_decisions = budget
        source = BlocklistSource(name="HighFeed", preset_values=["5.6.7.1", "5.6.7.0/24", "9.8.7.6"])
        monkeypatch.setattr(bi, "BLOCKLIST_SOURCES", [source])
        lapi = self._make_lapi()
        stats = self._run(cfg, lapi, monkeypatch)
        assert self._calls(lapi)[0]["ips"] == expected
        assert stats.imported_ok == budget

    def test_freed_slot_brings_another_covering_network_into_budget(self, monkeypatch):
        cfg = self._make_config()
        cfg.max_decisions = 3
        source = BlocklistSource(name="HighFeed", preset_values=[
            "5.6.7.1", "9.8.7.1", "5.6.7.0/24", "9.8.7.0/24", "2.3.4.5",
        ])
        monkeypatch.setattr(bi, "BLOCKLIST_SOURCES", [source])
        lapi = self._make_lapi()
        self._run(cfg, lapi, monkeypatch)
        assert self._calls(lapi)[0]["ips"] == ["5.6.7.0/24", "9.8.7.0/24", "2.3.4.5"]

    def test_refresh_and_new_hosts_share_coverage(self, monkeypatch):
        cfg = self._make_config()
        source = BlocklistSource(name="HighFeed", preset_values=[
            "5.6.7.1", "5.6.7.0/24", "9.8.7.1", "9.8.7.0/24", "2.3.4.5",
        ])
        monkeypatch.setattr(bi, "BLOCKLIST_SOURCES", [source])
        lapi = self._make_lapi()
        lapi.get_existing_ips.return_value = [
            ("5.6.7.1", timedelta(minutes=5)), ("9.8.7.0/24", timedelta(minutes=5)),
            ("2.3.4.0/24", timedelta(hours=4)),
        ]
        stats = self._run(cfg, lapi, monkeypatch)
        assert self._calls(lapi)[0]["ips"] == ["5.6.7.0/24", "2.3.4.5", "9.8.7.0/24"]
        assert (stats.new_ips, stats.refreshed_ips) == (2, 1)

    @pytest.mark.parametrize("consolidate", [False, True])
    def test_failed_network_write_cannot_suppress_later_host(self, monkeypatch, consolidate):
        high = BlocklistSource(name="HighFeed", preset_values=["5.6.7.0/24"])
        low = BlocklistSource(name="LowFeed", preset_values=["5.6.7.1"])
        monkeypatch.setattr(bi, "BLOCKLIST_SOURCES", [high, low])
        lapi = self._make_lapi()
        lapi.add_decisions.side_effect = [(0, 1), (1, 0)]
        stats = self._run(self._make_config(consolidate), lapi, monkeypatch)
        assert self._calls(lapi)[1]["ips"] == ["5.6.7.1"]
        assert stats.imported_failed == stats.imported_ok == 1

    def test_coverage_after_allowlist_and_before_metrics(self, monkeypatch, dummy_source, session_mock):
        cfg = self._make_config()
        cfg.allow_list = ["5.6.7.128/25"]
        cfg.allowlist_github = False
        session_mock.get.return_value.status_code = 200
        session_mock.get.return_value.iter_lines.return_value = [
            b"5.6.7.0/24", b"5.6.7.1", b"9.8.7.1", b"9.8.7.0/24",
        ]
        lapi = self._make_lapi()
        metrics = MagicMock()
        monkeypatch.setattr(bi, "BLOCKLIST_SOURCES", [dummy_source])
        monkeypatch.setattr(bi, "create_http_session", lambda *a, **kw: session_mock)
        monkeypatch.setattr(bi, "create_lapi_client_from_config", lambda *a, **kw: lapi)
        monkeypatch.setattr(bi, "get_metrics", lambda: metrics)
        stats = bi.run_import(cfg, logging.getLogger("test_network_coverage"))
        assert self._calls(lapi)[0]["ips"] == ["5.6.7.0/25", "9.8.7.0/24"]
        assert stats.imported_ok == 2
        assert metrics.record_source_success.call_args.kwargs["new_ip_count"] == 2
        assert metrics.record_source_success.call_args.kwargs["entry_count"] == 4

    @pytest.mark.parametrize("dry_run", [True, False])
    def test_legacy_consolidation_counts_only_uncovered_hosts(self, monkeypatch, dry_run):
        cfg = self._make_config(True)
        cfg.scenario_format = "legacy"
        cfg.dry_run = dry_run
        networks = BlocklistSource(name="Networks", preset_values=["5.6.7.0/24"])
        hosts = BlocklistSource(name="Hosts", preset_values=["5.6.7.1", "9.8.7.6"])
        monkeypatch.setattr(bi, "BLOCKLIST_SOURCES", [networks, hosts])
        lapi = self._make_lapi()
        stats = self._run(cfg, lapi, monkeypatch)
        assert stats.imported_ok == 2
        if dry_run:
            lapi.add_decisions.assert_not_called()
        else:
            assert self._calls(lapi) == [
                {"ips": ["5.6.7.0/24", "9.8.7.6"], "scenario": "external/blocklist (all sources)"},
            ]

    def test_lower_confidence_network_preserves_higher_confidence_host(self, monkeypatch):
        high = BlocklistSource(name="HighFeed", preset_values=["5.6.7.1"])
        low = BlocklistSource(name="LowFeed", preset_values=["5.6.7.0/24"])
        monkeypatch.setattr(bi, "BLOCKLIST_SOURCES", [low, high])
        lapi = self._make_lapi()
        self._run(self._make_config(True), lapi, monkeypatch)
        assert self._calls(lapi)[0]["ips"] == ["5.6.7.1"]
        assert self._calls(lapi)[1]["ips"] == ["5.6.7.0/24"]

    def test_shared_ip_gets_highest_confidence(self, monkeypatch):
        cfg = self._make_config()
        self._patch_sources(monkeypatch)
        lapi = self._make_lapi()
        self._run(cfg, lapi, monkeypatch)

        calls = self._calls(lapi)
        assert len(calls) == 2
        # HighFeed is processed first despite being defined second.
        assert calls[0]["scenario"] == "external/blocklist-import/highfeed/c90"
        assert calls[1]["scenario"] == "external/blocklist-import/lowfeed/c40"
        # The shared IP lands on the highest-confidence feed only.
        assert "192.0.2.1" in calls[0]["ips"]
        assert "192.0.2.1" not in calls[1]["ips"]
        assert sorted(calls[1]["ips"]) == ["192.0.2.2"]

    def test_consolidate_structured_keeps_per_feed_confidence(self, monkeypatch):
        cfg = self._make_config(consolidate=True)
        self._patch_sources(monkeypatch)
        lapi = self._make_lapi()
        self._run(cfg, lapi, monkeypatch)

        calls = self._calls(lapi)
        assert len(calls) == 2  # one consolidated alert per feed, not one mixed alert
        scenarios = {c["scenario"] for c in calls}
        assert scenarios == {
            "external/blocklist-import/highfeed/c90",
            "external/blocklist-import/lowfeed/c40",
        }
        assert "external/blocklist-import/all-sources" not in scenarios
        high = next(c for c in calls if "highfeed" in c["scenario"])
        low = next(c for c in calls if "lowfeed" in c["scenario"])
        assert sorted(high["ips"]) == ["192.0.2.1", "192.0.2.3"]
        assert low["ips"] == ["192.0.2.2"]

    def test_consolidate_legacy_stays_single_mixed_alert(self, monkeypatch):
        cfg = self._make_config(consolidate=True)
        cfg.scenario_format = "legacy"
        self._patch_sources(monkeypatch)
        lapi = self._make_lapi()
        self._run(cfg, lapi, monkeypatch)

        calls = self._calls(lapi)
        assert len(calls) == 1
        assert calls[0]["scenario"] == f"{cfg.decision_scenario} (all sources)"
        assert sorted(calls[0]["ips"]) == ["192.0.2.1", "192.0.2.2", "192.0.2.3"]


class TestStructuredScenarios:
    SCENARIO_RE = r"^external/blocklist-import/[a-z0-9]+(?:-[a-z0-9]+)*/c(?:[0-9]|[1-9][0-9]|100)$"

    def test_feed_slug(self):
        assert bi.feed_slug("Spamhaus DROP") == "spamhaus-drop"
        assert bi.feed_slug("Tor (dan.me.uk)") == "tor-dan-me-uk"
        assert bi.feed_slug("Blocklist.de all") == "blocklist-de-all"
        assert bi.feed_slug("Static scanner IPs (Censys)") == "static-scanner-ips-censys"
        assert bi.feed_slug("custom_blocklist_0") == "custom-blocklist-0"

    def test_netapi_scenario(self):
        config = Config(scenario_format="structured")
        source = next(s for s in bi.BLOCKLIST_SOURCES if s.enabled_key == "enable_netapi")
        assert bi.build_scenario(config, source.name) == "external/blocklist-import/netapi-honeypot-attackers/c85"

    def test_every_builtin_source_has_unique_slug_and_default(self):
        slugs = [bi.feed_slug(s.name) for s in bi.BLOCKLIST_SOURCES]
        assert len(slugs) == len(set(slugs))
        for slug in slugs:
            assert bi._SLUG_VALID_RE.match(slug), slug
            assert slug in bi.FEED_CONFIDENCE_DEFAULTS, slug
            assert 0 <= bi.FEED_CONFIDENCE_DEFAULTS[slug] <= 100

    def test_legacy_default_unchanged(self, clean_env, monkeypatch):
        monkeypatch.setattr(bi, "load_dotenv", lambda: None)
        config = Config.from_env()
        assert config.scenario_format == "legacy"
        assert bi.build_scenario(config, "Spamhaus DROP") == "external/blocklist (Spamhaus DROP)"
        assert bi.build_scenario(config, None) == "external/blocklist (all sources)"

    def test_legacy_respects_decision_scenario(self, clean_env, monkeypatch):
        monkeypatch.setattr(bi, "load_dotenv", lambda: None)
        monkeypatch.setenv("DECISION_SCENARIO", "external/malware")
        config = Config.from_env()
        assert bi.build_scenario(config, "IPsum") == "external/malware (IPsum)"

    def test_structured(self, clean_env, monkeypatch):
        import re as _re
        monkeypatch.setattr(bi, "load_dotenv", lambda: None)
        monkeypatch.setenv("SCENARIO_FORMAT", "Structured")
        config = Config.from_env()
        assert config.scenario_format == "structured"
        assert bi.build_scenario(config, "Spamhaus DROP") == "external/blocklist-import/spamhaus-drop/c95"
        assert bi.build_scenario(config, "Tor exit nodes") == "external/blocklist-import/tor-exit-nodes/c25"
        assert bi.build_scenario(config, "custom_blocklist_0") == "external/blocklist-import/custom-blocklist-0/c50"
        assert bi.build_scenario(config, None) == "external/blocklist-import/all-sources"
        for source in bi.BLOCKLIST_SOURCES:
            assert _re.match(self.SCENARIO_RE, bi.build_scenario(config, source.name)), source.name

    def test_structured_prefix_and_overrides(self, clean_env, monkeypatch):
        monkeypatch.setattr(bi, "load_dotenv", lambda: None)
        monkeypatch.setenv("SCENARIO_FORMAT", "structured")
        monkeypatch.setenv("SCENARIO_PREFIX", "external/feeds/")
        monkeypatch.setenv("FEED_CONFIDENCE", "tor-exit-nodes=10, Spamhaus DROP=99,custom_blocklist_0=150")
        config = Config.from_env()
        assert bi.build_scenario(config, "Tor exit nodes") == "external/feeds/tor-exit-nodes/c10"
        assert bi.build_scenario(config, "Spamhaus DROP") == "external/feeds/spamhaus-drop/c99"
        assert bi.build_scenario(config, "custom_blocklist_0") == "external/feeds/custom-blocklist-0/c100"

    def test_invalid_format_falls_back_to_legacy(self, clean_env, monkeypatch):
        monkeypatch.setattr(bi, "load_dotenv", lambda: None)
        monkeypatch.setenv("SCENARIO_FORMAT", "json")
        assert Config.from_env().scenario_format == "legacy"

    def test_parse_feed_confidence_skips_malformed(self, logger):
        parsed = bi.parse_feed_confidence("good=80,noequals,bad=abc,=5,neg=-3", logger)
        assert parsed == {"good": 80, "neg": 0}

    def test_add_decisions_uses_structured_scenario(self, lapi, session_mock):
        config = Config(scenario_format="structured")
        scenario = bi.build_scenario(config, "Feodo Tracker")
        lapi._get_machine_headers = MagicMock(return_value={"Authorization": "Bearer x"})
        resp = MagicMock(status_code=201)
        resp.json.return_value = ["1"]
        session_mock.post.return_value = resp
        lapi.add_decisions(["1.2.3.4"], "24h", "r", "ban", "blocklist-import", scenario)
        payload = session_mock.post.call_args.kwargs["json"][0]
        assert payload["scenario"] == "external/blocklist-import/feodo-tracker/c95"
        assert payload["decisions"][0]["scenario"] == "external/blocklist-import/feodo-tracker/c95"



# ===========================================================================
# 13. Provider minimum-interval enforcement + feed license metadata
# ===========================================================================


class TestProviderIntervalFloor:
    """Daemon mode must not fetch faster than a provider's published minimum."""

    def test_default_config_floor_from_dan_me_uk(self, clean_env):
        config = Config()
        floor, names = bi.provider_interval_floor_seconds(config)
        assert floor == 1800
        assert names == ["Tor (dan.me.uk)"]

    def test_floor_zero_when_tor_disabled(self, clean_env):
        config = Config(enable_tor=False)
        floor, names = bi.provider_interval_floor_seconds(config)
        assert floor == 0
        assert names == []

    def test_floor_zero_in_frequent_mode(self, clean_env):
        # "frequent" mode skips rate-limited sources, so none impose a floor.
        config = Config(mode="frequent")
        floor, names = bi.provider_interval_floor_seconds(config)
        assert floor == 0
        assert names == []

    def test_floor_applies_in_limited_mode(self, clean_env):
        config = Config(mode="limited")
        floor, _ = bi.provider_interval_floor_seconds(config)
        assert floor == 1800

    def test_apply_clamps_short_interval(self, clean_env, caplog):
        config = Config(interval=300)
        with caplog.at_level(logging.WARNING):
            clamped = bi.apply_provider_interval_floor(config, logging.getLogger("test"))
        assert clamped is True
        assert config.interval == 1800
        assert "dan.me.uk" in caplog.text

    def test_apply_leaves_sufficient_interval(self, clean_env):
        config = Config(interval=3600)
        assert bi.apply_provider_interval_floor(config, logging.getLogger("test")) is False
        assert config.interval == 3600

    def test_apply_leaves_run_once(self, clean_env):
        config = Config(interval=0)
        assert bi.apply_provider_interval_floor(config, logging.getLogger("test")) is False
        assert config.interval == 0


class TestSpamhausDropMetadata:
    """Spamhaus DROP license metadata must match the owning Terms of Use.

    Source: https://www.spamhaus.org/blocklists/drop-fair-use-policy/
    """

    def _source(self):
        for source in bi.BLOCKLIST_SOURCES:
            if source.name == "Spamhaus DROP":
                return source
        raise AssertionError("Spamhaus DROP source not found")

    def test_no_blanket_free_for_any_use_claim(self):
        note = self._source().license_note
        assert "Free for any use" not in note

    def test_note_references_owning_terms(self):
        note = self._source().license_note
        assert "spamhaus.org/blocklists/drop-fair-use-policy" in note
        assert "marketing" in note  # the Terms prohibit name use in marketing

    def test_commercial_use_not_blanket_ok(self):
        # The Terms grant no IP license and bar name use in commercial
        # materials; commercial_ok must not be an unconditional True.
        assert self._source().commercial_ok is not True

    def test_attribution_not_required_by_terms(self):
        # The Terms do not require credit; they restrict name use instead.
        assert self._source().attribution_required is not True
