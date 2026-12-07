import base64
from datetime import datetime, timedelta, timezone

import vpngate


def b64(text: str) -> str:
    return base64.b64encode(text.encode("utf-8")).decode("ascii")


def pool_server(**overrides):
    now = datetime.now(timezone.utc)
    values = dict(
        hostname="public-vpn-1",
        ip="1.1.1.1",
        country_name="Japan",
        country_code="JP",
        ping_ms=30,
        score=999,
        last_seen_at=(now - timedelta(hours=1)).isoformat().replace("+00:00", "Z"),
        probe_reason="tcp",
        tcp_probe={"status": "reachable"},
        config={"path": "pool/configs/abc.json"},
    )
    values.update(overrides)
    return values


# ---------------------------------------------------------------------------
# 池候选筛选
# ---------------------------------------------------------------------------
def test_select_pool_candidates_maps_pool_fields():
    result = vpngate.select_pool_candidates([pool_server()], 24.0)
    assert len(result) == 1
    row = result[0]
    assert row["host"] == "public-vpn-1"
    assert row["country_short"] == "JP"
    assert row["country_long"] == "Japan"
    assert row["ping"] == 30
    assert row["score"] == 999
    assert row["config_path"] == "pool/configs/abc.json"
    assert "config_b64" not in row


def test_select_pool_candidates_skips_udp_probe():
    assert vpngate.select_pool_candidates([pool_server(probe_reason="udp")], 24.0) == []


def test_select_pool_candidates_skips_unreachable():
    assert vpngate.select_pool_candidates([pool_server(tcp_probe={"status": "unreachable"})], 24.0) == []


def test_select_pool_candidates_skips_missing_probe():
    assert vpngate.select_pool_candidates([pool_server(tcp_probe=None)], 24.0) == []
    assert vpngate.select_pool_candidates([pool_server(tcp_probe="reachable")], 24.0) == []


def test_select_pool_candidates_respects_max_age():
    old = (datetime.now(timezone.utc) - timedelta(hours=48)).isoformat().replace("+00:00", "Z")
    assert vpngate.select_pool_candidates([pool_server(last_seen_at=old)], 24.0) == []
    # max_age_h=0 表示不做时间过滤
    assert len(vpngate.select_pool_candidates([pool_server(last_seen_at=old)], 0.0)) == 1


def test_select_pool_candidates_skips_missing_config_path():
    assert vpngate.select_pool_candidates([pool_server(config={})], 24.0) == []
    assert vpngate.select_pool_candidates([pool_server(config=None)], 24.0) == []


def test_select_pool_candidates_skips_incomplete_rows():
    assert vpngate.select_pool_candidates([pool_server(hostname="")], 24.0) == []
    assert vpngate.select_pool_candidates([pool_server(ip="")], 24.0) == []
    assert vpngate.select_pool_candidates([pool_server(last_seen_at=None)], 24.0) == []
    assert vpngate.select_pool_candidates(["not a dict"], 24.0) == []


def test_select_pool_candidates_handles_non_list():
    assert vpngate.select_pool_candidates({"servers": []}, 24.0) == []
    assert vpngate.select_pool_candidates(None, 24.0) == []


def test_select_pool_candidates_uppercases_country_code():
    result = vpngate.select_pool_candidates([pool_server(country_code="jp")], 24.0)
    assert result[0]["country_short"] == "JP"


# ---------------------------------------------------------------------------
# config 补拉（用假 session，不打真网络）
# ---------------------------------------------------------------------------
class FakeResponse:
    def __init__(self, payload, status=200):
        self._payload = payload
        self.status_code = status

    def raise_for_status(self):
        if self.status_code >= 400:
            raise RuntimeError(f"HTTP {self.status_code}")

    def json(self):
        return self._payload


class FakeSession:
    def __init__(self, routes):
        self.routes = routes
        self.requested = []

    def get(self, url, timeout=None):
        self.requested.append(url)
        for suffix, response in self.routes.items():
            if url.endswith(suffix):
                if isinstance(response, Exception):
                    raise response
                return response
        return FakeResponse({}, status=404)


def make_pool_cfg(**overrides):
    values = dict(
        vpngate_api="http://example.invalid/api",
        vpngate_mirror="https://example.invalid/mirror.json",
        worker_base="https://gate-worker.yls.qzz.io/check?sstp=vpn:vpn@",
        concurrency=4,
        check_timeout=5.0,
        deadline_s=60.0,
        http_timeout=5.0,
        max_check_nodes=0,
        public_dir="/tmp/public",
        template_html="/tmp/index.html",
        edge_hosts=("a.example.com:443",),
        optimal_api="",
        nodes_url="https://owner.github.io/repo/nodes.txt",
        min_success_ratio=0.0,
        max_residential_per_country=20,
        max_datacenter_per_country=10,
    )
    values.update(overrides)
    return vpngate.Config(**values)


def test_fetch_pool_configs_replaces_path_with_b64():
    cfg = make_pool_cfg(pool_config_base="https://cdn.example.com")
    session = FakeSession({"abc.json": FakeResponse({"openvpn_config_base64": b64("proto tcp\nremote 1.1.1.1 443\n")})})
    rows = vpngate.fetch_pool_configs(
        [{"host": "h", "ip": "1.1.1.1", "config_path": "pool/configs/abc.json"}], cfg, session
    )
    assert len(rows) == 1
    assert rows[0]["config_b64"]
    assert "config_path" not in rows[0]
    assert session.requested == ["https://cdn.example.com/pool/configs/abc.json"]


def test_fetch_pool_configs_drops_failures():
    cfg = make_pool_cfg(pool_config_base="https://cdn.example.com")
    session = FakeSession(
        {
            "good.json": FakeResponse({"openvpn_config_base64": b64("proto tcp\n")}),
            "empty.json": FakeResponse({"openvpn_config_base64": ""}),
            "boom.json": RuntimeError("network down"),
            "notdict.json": FakeResponse(["a list"]),
        }
    )
    candidates = [
        {"host": "a", "ip": "1.1.1.1", "config_path": "pool/configs/good.json"},
        {"host": "b", "ip": "1.1.1.2", "config_path": "pool/configs/empty.json"},
        {"host": "c", "ip": "1.1.1.3", "config_path": "pool/configs/boom.json"},
        {"host": "d", "ip": "1.1.1.4", "config_path": "pool/configs/notdict.json"},
        {"host": "e", "ip": "1.1.1.5", "config_path": "pool/configs/missing.json"},
    ]
    rows = vpngate.fetch_pool_configs(candidates, cfg, session)
    assert [r["host"] for r in rows] == ["a"]


def test_fetch_pool_configs_empty_candidates():
    assert vpngate.fetch_pool_configs([], make_pool_cfg(), FakeSession({})) == []


def test_pool_rows_flow_into_to_sstp_nodes():
    """池 row 补完 config 后必须能被现有 to_sstp_nodes 吃下（字段名对齐）。"""
    cfg = make_pool_cfg(pool_config_base="https://cdn.example.com")
    session = FakeSession({"abc.json": FakeResponse({"openvpn_config_base64": b64("proto tcp\nremote 1.1.1.1 443\n")})})
    rows = vpngate.fetch_pool_configs(
        [
            {
                "host": "public-vpn-1",
                "ip": "1.1.1.1",
                "country_long": "Japan",
                "country_short": "JP",
                "config_path": "pool/configs/abc.json",
                "ping": 30,
                "score": 999,
            }
        ],
        cfg,
        session,
    )
    nodes = vpngate.to_sstp_nodes(rows)
    assert len(nodes) == 1
    assert nodes[0].host == "public-vpn-1.opengw.net"
    assert nodes[0].port == 443
    assert nodes[0].country_code == "JP"
    assert nodes[0].ping == 30


# ---------------------------------------------------------------------------
# 开关与环境变量
# ---------------------------------------------------------------------------
def test_use_pool_defaults_on(monkeypatch):
    monkeypatch.setenv("CHECK_WORKER", "https://gate-worker.yls.qzz.io/check?sstp=vpn:vpn@")
    monkeypatch.delenv("USE_POOL", raising=False)
    assert vpngate.Config.load().use_pool is True


def test_use_pool_can_be_disabled(monkeypatch):
    monkeypatch.setenv("CHECK_WORKER", "https://gate-worker.yls.qzz.io/check?sstp=vpn:vpn@")
    monkeypatch.setenv("USE_POOL", "0")
    assert vpngate.Config.load().use_pool is False


def test_use_pool_accepts_truthy_and_falsy(monkeypatch):
    monkeypatch.setenv("CHECK_WORKER", "https://gate-worker.yls.qzz.io/check?sstp=vpn:vpn@")
    for raw, expected in (("1", True), ("true", True), ("yes", True), ("on", True),
                          ("0", False), ("false", False), ("no", False), ("off", False)):
        monkeypatch.setenv("USE_POOL", raw)
        assert vpngate.Config.load().use_pool is expected, raw


def test_use_pool_rejects_garbage(monkeypatch):
    monkeypatch.setenv("CHECK_WORKER", "https://gate-worker.yls.qzz.io/check?sstp=vpn:vpn@")
    monkeypatch.setenv("USE_POOL", "banana")
    try:
        vpngate.Config.load()
    except vpngate.ConfigError:
        return
    raise AssertionError("非法 USE_POOL 应当报 ConfigError")


def test_pool_env_overrides(monkeypatch):
    monkeypatch.setenv("CHECK_WORKER", "https://gate-worker.yls.qzz.io/check?sstp=vpn:vpn@")
    monkeypatch.setenv("USE_POOL", "1")
    monkeypatch.setenv("POOL_SERVERS", "https://example.com/s.json")
    monkeypatch.setenv("POOL_CONFIG_BASE", "https://example.com/")
    monkeypatch.setenv("POOL_MAX_AGE_H", "48")
    monkeypatch.setenv("POOL_CONFIG_CONCURRENCY", "8")
    cfg = vpngate.Config.load()
    assert cfg.use_pool is True
    assert cfg.pool_servers == "https://example.com/s.json"
    assert cfg.pool_config_base == "https://example.com/"
    assert cfg.pool_max_age_h == 48.0
    assert cfg.pool_config_concurrency == 8


def test_pool_env_blank_falls_back_to_default(monkeypatch):
    monkeypatch.setenv("CHECK_WORKER", "https://gate-worker.yls.qzz.io/check?sstp=vpn:vpn@")
    monkeypatch.setenv("POOL_SERVERS", "   ")
    monkeypatch.setenv("POOL_CONFIG_BASE", "")
    cfg = vpngate.Config.load()
    assert cfg.pool_servers == vpngate.DEFAULT_POOL_SERVERS
    assert cfg.pool_config_base == vpngate.DEFAULT_POOL_CONFIG_BASE


def test_fetch_pool_returns_empty_when_no_candidates(monkeypatch):
    cfg = make_pool_cfg(pool_servers="https://example.com/s.json")
    session = FakeSession({"s.json": FakeResponse({"servers": [pool_server(probe_reason="udp")]})})
    rows, source = vpngate.fetch_pool(cfg, session)
    assert rows == []
    assert "empty" in source


def test_fetch_pool_end_to_end_with_fake_session():
    cfg = make_pool_cfg(pool_servers="https://example.com/s.json", pool_config_base="https://example.com/")
    session = FakeSession(
        {
            "s.json": FakeResponse({"servers": [pool_server()]}),
            "abc.json": FakeResponse({"openvpn_config_base64": b64("proto tcp\nremote 1.1.1.1 443\n")}),
        }
    )
    rows, source = vpngate.fetch_pool(cfg, session)
    assert len(rows) == 1
    assert "vpngate-pool" in source
    assert rows[0]["config_b64"]
