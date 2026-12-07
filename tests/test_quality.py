import vpngate
from vpngate import Node


def node(**overrides):
    values = dict(
        host="a.opengw.net", port=443, ip="1.1.1.1",
        country="Japan", country_code="JP",
        ping=30, score=1000, sessions=20, speed_bps=100_000_000,
    )
    values.update(overrides)
    return Node(**values)


# ---------------------------------------------------------------------------
# 池侧质量字段进 Node / 产物
# ---------------------------------------------------------------------------
def test_node_to_dict_carries_pool_quality_fields():
    d = node().to_dict()
    assert d["sessions"] == 20
    assert d["speed_bps"] == 100_000_000


def test_node_quality_fields_default_none():
    """官方 CSV 源没有这两个字段 → 必须是 None,不能是 0。"""
    d = Node("h", 443, "1.1.1.1", "Japan", "JP").to_dict()
    assert d["sessions"] is None
    assert d["speed_bps"] is None


def test_to_sstp_nodes_reads_pool_quality_fields():
    import base64
    cfg_b64 = base64.b64encode(b"proto tcp\nremote 1.1.1.1 443\n").decode("ascii")
    rows = [{
        "host": "public-vpn-1", "ip": "1.1.1.1",
        "country_long": "Japan", "country_short": "JP",
        "config_b64": cfg_b64, "ping": 30, "score": 1000,
        "sessions": 66, "speed_bps": 149_000_000,
    }]
    n = vpngate.to_sstp_nodes(rows)[0]
    assert n.sessions == 66
    assert n.speed_bps == 149_000_000


def test_to_sstp_nodes_quality_fields_none_when_absent():
    import base64
    cfg_b64 = base64.b64encode(b"proto tcp\nremote 1.1.1.1 443\n").decode("ascii")
    rows = [{
        "host": "public-vpn-1", "ip": "1.1.1.1",
        "country_long": "Japan", "country_short": "JP",
        "config_b64": cfg_b64, "ping": 30, "score": 1000,
    }]
    n = vpngate.to_sstp_nodes(rows)[0]
    assert n.sessions is None
    assert n.speed_bps is None


def test_select_pool_candidates_carries_quality_fields():
    from datetime import datetime, timedelta, timezone
    now = datetime.now(timezone.utc)
    server = {
        "hostname": "h", "ip": "1.1.1.1",
        "country_name": "Japan", "country_code": "JP",
        "ping_ms": 30, "score": 1000,
        "num_vpn_sessions": 66, "speed_bps": 149_000_000,
        "last_seen_at": (now - timedelta(hours=1)).isoformat().replace("+00:00", "Z"),
        "probe_reason": "tcp",
        "tcp_probe": {"status": "reachable"},
        "config": {"path": "pool/configs/a.json"},
    }
    c = vpngate.select_pool_candidates([server], 24.0)[0]
    assert c["sessions"] == 66
    assert c["speed_bps"] == 149_000_000


# ---------------------------------------------------------------------------
# 质量排序键
# ---------------------------------------------------------------------------
def test_quality_sort_residential_first():
    res = {"residential": "residential", "score": 1, "latency_ms": 9999}
    dc = {"residential": "datacenter", "score": 999999, "latency_ms": 1}
    ordered = sorted([dc, res], key=vpngate.quality_sort_key)
    assert ordered[0] is res, "住宅必须排在机房前,即使机房 score 更高、延迟更低"


def test_quality_sort_latency_beats_score():
    """同为住宅时,latency 低者在前 —— 哪怕它 score 更低。

    ★ 2026-12-07 实测纠正(此前断言相反,已推翻):
    score 与 latency 是【正相关 r=+0.606】,高分组 latency 中位 5974ms
    vs 低分组 3818ms —— score 高的节点反而更慢。score 是 VPN Gate 累积量
    (老节点分高,老节点也更慢更挤),所以绝不能当主排序键,只作同延迟的 tie-breaker。
    """
    fast_low_score = {"residential": "residential", "score": 100_000, "latency_ms": 1000}
    slow_high_score = {"residential": "residential", "score": 2_000_000, "latency_ms": 5000}
    ordered = sorted([slow_high_score, fast_low_score], key=vpngate.quality_sort_key)
    assert ordered[0] is fast_low_score


def test_quality_sort_score_breaks_latency_tie():
    """同延迟时 score 高者在前 —— score 只在这个位置起作用。"""
    a = {"residential": "residential", "score": 1000, "latency_ms": 100}
    b = {"residential": "residential", "score": 900, "latency_ms": 100}
    ordered = sorted([b, a], key=vpngate.quality_sort_key)
    assert ordered[0] is a


def test_quality_sort_missing_latency_goes_last():
    has = {"residential": "residential", "score": 1000, "latency_ms": 5000}
    none = {"residential": "residential", "score": 1000, "latency_ms": None}
    ordered = sorted([none, has], key=vpngate.quality_sort_key)
    assert ordered[0] is has


def test_quality_sort_missing_score_still_sorts_by_latency():
    """score 为 None 不能当 0 参与比较,但也不该把节点踢到最后 —— latency 才是主键。"""
    has = {"residential": "residential", "score": 1, "latency_ms": 5000}
    none = {"residential": "residential", "score": None, "latency_ms": 100}
    ordered = sorted([has, none], key=vpngate.quality_sort_key)
    assert ordered[0] is none, "score 缺失不该压过 latency 主键"


def test_quality_sort_all_fields_missing():
    """全 None 也不能抛错。"""
    blank = {"residential": "unknown"}
    vpngate.quality_sort_key(blank)


def test_quality_sort_ignores_sessions_and_speed():
    """sessions / speed_bps 与延迟无关(实测 r≈-0.077),不应影响排序。"""
    a = {"residential": "residential", "score": 1000, "latency_ms": 100,
         "sessions": 354, "speed_bps": 5_000_000}
    b = {"residential": "residential", "score": 1000, "latency_ms": 100,
         "sessions": 2, "speed_bps": 1_000_000_000}
    assert vpngate.quality_sort_key(a) == vpngate.quality_sort_key(b)


def test_quality_sort_full_ordering():
    """综合:住宅 > 机房;同为住宅 latency 低 > 高;同 latency score 高 > 低。"""
    items = [
        {"residential": "datacenter", "score": 9_999_999, "latency_ms": 1},
        {"residential": "residential", "score": 100, "latency_ms": 900},
        {"residential": "residential", "score": 900, "latency_ms": 500},
        {"residential": "residential", "score": 100, "latency_ms": 500},
    ]
    ordered = sorted(items, key=vpngate.quality_sort_key)
    assert ordered[0]["latency_ms"] == 500 and ordered[0]["score"] == 900
    assert ordered[1]["latency_ms"] == 500 and ordered[1]["score"] == 100
    assert ordered[2]["latency_ms"] == 900
    assert ordered[3]["residential"] == "datacenter"


# ---------------------------------------------------------------------------
# build_outputs 与 build_nodes_text 排序一致性
# ---------------------------------------------------------------------------
def test_build_outputs_uses_quality_sort():
    results = [
        {"host": "dc.opengw.net", "port": 443, "success": True, "country": "Japan",
         "country_code": "JP", "residential": "datacenter", "latency_ms": 10,
         "score": 9_999_999, "worker_error": False},
        {"host": "slow.opengw.net", "port": 443, "success": True, "country": "Japan",
         "country_code": "JP", "residential": "residential", "latency_ms": 9000,
         "score": 2_000_000, "worker_error": False},
        {"host": "fast.opengw.net", "port": 443, "success": True, "country": "Japan",
         "country_code": "JP", "residential": "residential", "latency_ms": 5000,
         "score": 100, "worker_error": False},
    ]
    data = vpngate.build_outputs(
        results=results, raw_count=3, sstp_count=3,
        source="pool", worker_host="w", duration_s=1.0, timed_out=0,
    )
    hosts = [n["host"] for n in data["countries"]["JP"]["nodes"]]
    # 住宅优先 → latency 低者在前 → 机房垫底(即使它 latency 最低、score 最高)
    assert hosts == ["fast.opengw.net", "slow.opengw.net", "dc.opengw.net"]


def test_build_nodes_text_picks_lowest_latency_within_cap():
    """截断时按 latency 优先取 —— score 只在同延迟时作 tie-breaker。"""
    data = {"countries": {"JP": {"code": "JP", "name": "日本", "count": 3,
                                 "residential": 3, "datacenter": 0, "unknown": 0, "nodes": [
        {"host": "slow-good.opengw.net", "port": 443, "residential": "residential",
         "latency_ms": 9000, "score": 2_000_000},
        {"host": "fast-bad.opengw.net", "port": 443, "residential": "residential",
         "latency_ms": 100, "score": 100},
        {"host": "mid.opengw.net", "port": 443, "residential": "residential",
         "latency_ms": 500, "score": 500_000},
    ]}}}
    cfg = vpngate.Config(
        vpngate_api="", vpngate_mirror="",
        worker_base="https://w.invalid/check?sstp=vpn:vpn@",
        concurrency=1, check_timeout=1.0, deadline_s=1.0, http_timeout=1.0,
        max_check_nodes=0, public_dir="/tmp/p", template_html="/tmp/i.html",
        edge_hosts=("e.example.com:443",), optimal_api="", nodes_url="",
        min_success_ratio=0.0, max_residential_per_country=1, max_datacenter_per_country=1,
    )
    text = vpngate.build_nodes_text(data, ["e.example.com:443"], cfg)
    assert "fast-bad.opengw.net" in text, "应选 latency 最低的,即使它 score 最低"
    assert "slow-good.opengw.net" not in text


# ---------------------------------------------------------------------------
# 备注带带宽
# ---------------------------------------------------------------------------
def test_format_bandwidth_mbps():
    assert vpngate.format_bandwidth(160_530_476) == "161M"
    assert vpngate.format_bandwidth(1_000_000) == "1M"
    assert vpngate.format_bandwidth(4077528835) == "4078M"


def test_format_bandwidth_edge_cases():
    assert vpngate.format_bandwidth(None) == ""
    assert vpngate.format_bandwidth(0) == ""
    assert vpngate.format_bandwidth(-5) == ""
    assert vpngate.format_bandwidth("abc") == ""
    # 不足 1Mbps 的取整到 1M,不显示 0M
    assert vpngate.format_bandwidth(500_000) == "1M"


def test_build_nodes_text_remark_carries_bandwidth():
    data = {"countries": {"JP": {"code": "JP", "name": "日本", "count": 1,
                                 "residential": 1, "datacenter": 0, "unknown": 0, "nodes": [
        {"host": "a.opengw.net", "port": 443, "residential": "residential",
         "latency_ms": 100, "score": 1000, "speed_bps": 161_000_000},
    ]}}}
    cfg = vpngate.Config(
        vpngate_api="", vpngate_mirror="",
        worker_base="https://w.invalid/check?sstp=vpn:vpn@",
        concurrency=1, check_timeout=1.0, deadline_s=1.0, http_timeout=1.0,
        max_check_nodes=0, public_dir="/tmp/p", template_html="/tmp/i.html",
        edge_hosts=("e.example.com:443",), optimal_api="", nodes_url="",
        min_success_ratio=0.0, max_residential_per_country=1, max_datacenter_per_country=1,
    )
    text = vpngate.build_nodes_text(data, ["e.example.com:443"], cfg)
    assert "#日本-住宅-01-161M$" in text
    # 行格式不变:仍是一 # 一 $
    line = text.strip()
    assert line.count("#") == 1 and line.count("$") == 1


def test_build_nodes_text_remark_omits_bandwidth_when_missing():
    """官方 CSV 源没有 speed_bps → 备注退回旧格式,不能出现空的 `-`。"""
    data = {"countries": {"JP": {"code": "JP", "name": "日本", "count": 1,
                                 "residential": 1, "datacenter": 0, "unknown": 0, "nodes": [
        {"host": "a.opengw.net", "port": 443, "residential": "residential",
         "latency_ms": 100, "score": 1000},
    ]}}}
    cfg = vpngate.Config(
        vpngate_api="", vpngate_mirror="",
        worker_base="https://w.invalid/check?sstp=vpn:vpn@",
        concurrency=1, check_timeout=1.0, deadline_s=1.0, http_timeout=1.0,
        max_check_nodes=0, public_dir="/tmp/p", template_html="/tmp/i.html",
        edge_hosts=("e.example.com:443",), optimal_api="", nodes_url="",
        min_success_ratio=0.0, max_residential_per_country=1, max_datacenter_per_country=1,
    )
    text = vpngate.build_nodes_text(data, ["e.example.com:443"], cfg)
    assert "#日本-住宅-01$" in text
    assert "01-$" not in text, "带宽缺失时不该留空的分隔符"
