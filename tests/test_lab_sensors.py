"""Lab: the sensor parser against lines in the exact shape REAL Suricata 8.0.8 and REAL Zeek 9.0.2 wrote (from MIT-licensed sample
captures; addresses are RFC1918 or documentation). No docker, no network."""
import json
import os

import pytest

from lab import sensors_real
from reflex import sensor

EVE_DNS = '{"timestamp":"2026-11-18T11:06:41.619998+0000","flow_id":411073790950474,"pcap_cnt":162,"event_type":"dns","src_ip":"10.0.0.5","src_port":53001,"dest_ip":"10.0.0.53","dest_port":53,"proto":"UDP","ip_v":4,"pkt_src":"wire/pcap","dns":{"version":3,"type":"request","tx_id":0,"id":53001,"flags":"100","rd":true,"opcode":0,"rcode":"NOERROR","queries":[{"rrname":"nginxmysql.com","rrtype":"A"}]}}'
EVE_FLOW = '{"timestamp":"2026-12-01T09:50:53.525092+0000","flow_id":1495587885944830,"event_type":"flow","src_ip":"172.17.0.1","src_port":55434,"dest_ip":"172.17.0.3","dest_port":3000,"ip_v":4,"proto":"TCP","app_proto":"http","flow":{"pkts_toserver":7,"pkts_toclient":5,"bytes_toserver":660,"bytes_toclient":10793,"start":"2026-12-01T09:50:53.544826+0000","end":"2026-12-01T09:50:53.555515+0000","age":0,"state":"closed","reason":"shutdown","alerted":false,"tx_cnt":1},"tcp":{"tcp_flags":"1b","tcp_flags_ts":"1b","tcp_flags_tc":"1b","syn":true,"fin":true,"psh":true,"ack":true,"state":"closed","ts_max_regions":1,"tc_max_regions":1}}'
EVE_TLS = '{"timestamp":"2026-11-19T14:53:20.549999+0000","flow_id":177162886820625,"pcap_cnt":55,"event_type":"tls","src_ip":"10.0.0.40","src_port":40030,"dest_ip":"198.51.100.70","dest_port":8080,"proto":"TCP","ip_v":4,"pkt_src":"wire/pcap","tls":{"subject":"CN=CyberStrikeAI","issuerdn":"CN=CyberStrikeAI","serial":"69:7D:88:3E","fingerprint":"01:54:02:74","version":"TLS 1.2","notbefore":"2026-11-23T21:26:25","notafter":"2027-11-23T21:26:25","ja4":"t12i010000_648b5c445417_d2e2adf7177b"}}'
EVE_STATS = '{"timestamp":"2026-12-01T09:50:54.000000+0000","event_type":"stats","stats":{"uptime":1}}'
ZEEK_CONN_JSON = '{"ts":1795200000.809999,"uid":"C9WEXd4MsrOFtvb6vh","id.orig_h":"10.0.0.44","id.orig_p":42104,"id.resp_h":"10.0.0.9","id.resp_p":8000,"proto":"tcp","service":"http","duration":0.059999942779541016,"orig_bytes":187,"resp_bytes":117,"conn_state":"SF","local_orig":true,"local_resp":true,"missed_bytes":0,"history":"ShADdFf","orig_pkts":5,"orig_ip_bytes":387,"resp_pkts":3,"resp_ip_bytes":237,"ip_proto":6}'
ZEEK_SSL_JSON = '{"ts":1795000000.04,"uid":"CvUrbJ2GJU55asXkEg","id.orig_h":"10.0.0.5","id.orig_p":40001,"id.resp_h":"198.51.100.80","id.resp_p":443,"server_name":"api.deepseek.com","resumed":false,"established":false,"ssl_history":"C"}'
ZEEK_CONN_TSV = ("#separator \\x09\n#set_separator\t,\n#empty_field\t(empty)\n#unset_field\t-\n#path\tconn\n#open\t2026-12-12-14-41-56\n"
                 "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tservice\tduration\torig_bytes\tresp_bytes\tconn_state\tlocal_orig\tlocal_resp\tmissed_bytes\thistory\torig_pkts\torig_ip_bytes\tresp_pkts\tresp_ip_bytes\ttunnel_parents\tip_proto\n"
                 "#types\ttime\tstring\taddr\tport\taddr\tport\tenum\tstring\tinterval\tcount\tcount\tstring\tbool\tbool\tcount\tstring\tcount\tcount\tcount\tcount\tset[string]\tcount\n"
                 "1795200000.729999\tCQ9xks23osvfdRY5Va\t10.0.0.43\t42103\t198.51.100.51\t80\ttcp\thttp\t0.060000\t183\t128\tSF\tT\tT\t0\tShADdFf\t5\t383\t3\t248\t-\t6\n"
                 "#close\t2026-12-12-14-41-56\n")


def _write(tmp_path, name, text):
    p = tmp_path / name
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text)


def test_eve_flow_opener_stats_ignored(tmp_path):
    _write(tmp_path, "s/eve.json", "\n".join([EVE_FLOW, EVE_STATS]) + "\n")
    rep = sensors_real.check_outputs(tmp_path)
    k = rep["kinds"]["suricata"]
    assert (k["lines"], k["parsed"], k["invalid"], k["other"]) == (2, 2, 0, 1)
    assert k["by_type"] == {"conn": 1, "other": 1}
    assert rep["summary"]["outbound"] == 0      # 172.17.0.1 -> 172.17.0.3 is private on both ends
    assert not rep["mismatches"]


def test_eve_dns_request_is_read():
    """Suricata 8 writes dns.type 'request' and the name under dns.queries[].rrname; the parser must not drop it."""
    r = list(sensor.records("suricata", [EVE_DNS]))[0]
    assert r["type"] == "dns" and r["query"] == "nginxmysql.com" and r["qtype"] == "A"


def test_eve_tls_ja4_is_read():
    r = list(sensor.records("suricata", [EVE_TLS]))[0]
    assert r["type"] == "ssl" and r["ja4"] == "t12i010000_648b5c445417_d2e2adf7177b"


def test_eve_tls_without_sni_is_reported(tmp_path):
    _write(tmp_path, "eve.json", EVE_TLS + "\n")
    rep = sensors_real.check_outputs(tmp_path)
    assert "suricata:tls_sni_empty" in rep["mismatches"]


def test_zeek_json_and_tsv_conn_both_give_an_opener():
    j = list(sensor.records("zeek:conn", [ZEEK_CONN_JSON]))[0]
    t = list(sensor.records("zeek:conn", ZEEK_CONN_TSV.splitlines()))
    assert j["opener"] is True and j["ts"] == 1795200000 and j["dport"] == 8000
    assert len(t) == 1 and t[0]["opener"] is True and t[0]["src"] == "10.0.0.43" and t[0]["ts"] == 1795200000


def test_check_outputs_counts_and_bad_lines(tmp_path):
    _write(tmp_path, "z/conn.log", ZEEK_CONN_JSON + "\nnot json {\n")
    _write(tmp_path, "z/ssl.log", ZEEK_SSL_JSON + "\n")
    _write(tmp_path, "z/tsv/conn.log", ZEEK_CONN_TSV)
    rep = sensors_real.check_outputs(tmp_path)
    c = rep["kinds"]["zeek:conn"]
    assert (c["files"], c["lines"], c["parsed"], c["invalid"]) == (2, 3, 2, 1)
    assert c["invalid_samples"][0]["line"] == "not json {" and "JSON" in c["invalid_samples"][0]["why"]
    assert rep["kinds"]["zeek:ssl"]["parsed"] == 1
    assert rep["summary"]["outbound"] == 1          # only 10.0.0.43 -> 198.51.100.51 leaves the private range
    assert "zeek:ssl:ssl_no_ja3_field" in rep["mismatches"]


@pytest.mark.skipif(not os.environ.get("LAB_SENSOR_OUT"), reason="LAB_SENSOR_OUT not set")
def test_real_outputs_have_no_invalid_lines():
    rep = sensors_real.check_outputs(os.environ["LAB_SENSOR_OUT"])
    assert rep["kinds"]
    assert all(k["invalid"] == 0 for k in rep["kinds"].values()), json.dumps({n: k["invalid_samples"] for n, k in rep["kinds"].items()})
