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


def test_quality_sort_score_beats_latency():
    """同为住宅时,score 高者在前 —— 哪怕它延迟更高。

    依据:score 与检测侧延迟 r=+0.515,是最强的池侧信号;
    latency_ms 只是美国 CF 边缘视角的同批内部排序。
    """
    hi_score = {"residential": "residential", "score": 2_000_000, "latency_ms": 5000}
    lo_score = {"residential": "residential", "score": 100_000, "latency_ms": 1000}
    ordered = sorted([lo_score, hi_score], key=vpngate.quality_sort_key)
    assert ordered[0] is hi_score


def test_quality_sort_latency_breaks_score_tie():
    a = {"residential": "residential", "score": 1000, "latency_ms": 100}
    b = {"residential": "residential", "score": 1000, "latency_ms": 900}
    ordered = sorted([b, a], key=vpngate.quality_sort_key)
    assert ordered[0] is a


def test_quality_sort_missing_score_goes_last():
    """score 为 None 不能当 0 参与比较 —— 必须排到有分值的后面。"""
    has = {"residential": "residential", "score": 1, "latency_ms": 100}
    none = {"residential": "residential", "score": None, "latency_ms": 1}
    ordered = sorted([none, has], key=vpngate.quality_sort_key)
    assert ordered[0] is has, "score=None 的节点不该因为延迟低就排前面"


def test_quality_sort_missing_latency_goes_last():
    has = {"residential": "residential", "score": 1000, "latency_ms": 5000}
    none = {"residential": "residential", "score": 1000, "latency_ms": None}
    ordered = sorted([none, has], key=vpngate.quality_sort_key)
    assert ordered[0] is has


def test_quality_sort_all_fields_missing():
    """全 None 也不能抛错。"""
    blank = {"residential": "unknown"}
    vpngate.quality_sort_key(blank)


def test_quality_sort_ignores_sessions_and_speed():
    """sessions / speed_bps 与延迟无关(实测 r≈0),不应影响排序。"""
    a = {"residential": "residential", "score": 1000, "latency_ms": 100,
         "sessions": 354, "speed_bps": 5_000_000}
    b = {"residential": "residential", "score": 1000, "latency_ms": 100,
         "sessions": 2, "speed_bps": 1_000_000_000}
    assert vpngate.quality_sort_key(a) == vpngate.quality_sort_key(b)


def test_quality_sort_full_ordering():
    """综合:住宅 > 机房;同为住宅 score 高 > 低;同 score 延迟低 > 高。"""
    items = [
        {"residential": "datacenter", "score": 9_999_999, "latency_ms": 1},
        {"residential": "residential", "score": 100, "latency_ms": 100},
        {"residential": "residential", "score": 900, "latency_ms": 9000},
        {"residential": "residential", "score": 900, "latency_ms": 500},
    ]
    ordered = sorted(items, key=vpngate.quality_sort_key)
    assert ordered[0]["score"] == 900 and ordered[0]["latency_ms"] == 500
    assert ordered[1]["score"] == 900 and ordered[1]["latency_ms"] == 9000
    assert ordered[2]["score"] == 100
    assert ordered[3]["residential"] == "datacenter"


# ---------------------------------------------------------------------------
# build_outputs 与 build_nodes_text 排序一致性
# ---------------------------------------------------------------------------
def test_build_outputs_uses_quality_sort():
    results = [
        {"host": "dc.opengw.net", "port": 443, "success": True, "country": "Japan",
         "country_code": "JP", "residential": "datacenter", "latency_ms": 10,
         "score": 9_999_999, "worker_error": False},
        {"host": "lo.opengw.net", "port": 443, "success": True, "country": "Japan",
         "country_code": "JP", "residential": "residential", "latency_ms": 9000,
         "score": 100, "worker_error": False},
        {"host": "hi.opengw.net", "port": 443, "success": True, "country": "Japan",
         "country_code": "JP", "residential": "residential", "latency_ms": 5000,
         "score": 2_000_000, "worker_error": False},
    ]
    data = vpngate.build_outputs(
        results=results, raw_count=3, sstp_count=3,
        source="pool", worker_host="w", duration_s=1.0, timed_out=0,
    )
    hosts = [n["host"] for n in data["countries"]["JP"]["nodes"]]
    assert hosts == ["hi.opengw.net", "lo.opengw.net", "dc.opengw.net"]


def test_build_nodes_text_picks_highest_score_within_cap():
    """截断时必须按质量排序取,不是按延迟取。"""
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
    assert "slow-good.opengw.net" in text, "应选 score 最高的,即使它延迟最高"
    assert "fast-bad.opengw.net" not in text
