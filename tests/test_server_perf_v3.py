import json
import sqlite3
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from fastapi import FastAPI
from fastapi.testclient import TestClient

from server import (
    app as server,
    buyer_notifications,
    commerce,
    ip_reputation,
    live_events,
    operations as ops,
    reach_monitor,
    security_routes,
    server_metrics,
)


class _TrackingConn:
    """Proxy sqlite3.Connection recording normalized SQL statements and lifecycle."""

    def __init__(self, inner: sqlite3.Connection, sql_log: list[str], open_set: set[int] | None = None) -> None:
        self._inner = inner
        self._sql_log = sql_log
        self._open_set = open_set
        if open_set is not None:
            open_set.add(id(self))

    def execute(self, sql, *args, **kwargs):
        self._sql_log.append(" ".join(str(sql).strip().split()).upper())
        return self._inner.execute(sql, *args, **kwargs)

    def executescript(self, sql):
        self._sql_log.append("EXECUTESCRIPT " + " ".join(str(sql).strip().split()).upper()[:80])
        return self._inner.executescript(sql)

    def commit(self):
        self._sql_log.append("COMMIT")
        return self._inner.commit()

    def close(self):
        if self._open_set is not None:
            self._open_set.discard(id(self))
        return self._inner.close()

    def __getattr__(self, item):
        return getattr(self._inner, item)


class ServerPerfV3Tests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = str(Path(self.tmp.name) / "monitor.db")
        self.ca_path = str(Path(self.tmp.name) / "root.crt")
        self.patch = mock.patch.multiple(
            server,
            DB_PATH=self.db_path,
            SHARED_SECRET="perf-v3-secret",
            DASHBOARD_USERNAME="test-admin",
            DASHBOARD_PASSWORD="test-admin-password",
            APP_VERSION="2.2.9",
            TLS_CA_CERT_PATH=self.ca_path,
            PUBLIC_BASE_URL="",
        )
        self.patch.start()
        server._next_cleanup_monotonic = 0.0
        server.init_db()
        server_metrics.metrics.reset()
        live_events.bus.reset()
        self.client = TestClient(server.app)
        self.admin_auth = ("test-admin", "test-admin-password")

    def tearDown(self):
        live_events.bus.reset()
        server_metrics.metrics.reset()
        self.patch.stop()
        self.tmp.cleanup()

    def test_reach_monitor_dual_stack_upsert_preserves_v4_and_updates_v6(self):
        conn = server.db()
        try:
            reach_monitor.init_db(conn)
            conn.execute(
                "INSERT INTO hosts(host_id,last_seen,agent_version,node_id,config_json) VALUES('h-ds', ?, '2.2.9', 'n-ds', '{}')",
                (int(time.time()),),
            )
            conn.commit()
            calls = [0]

            def _fake_meas(target, port, protocol, regions=None, api_key="", conn=None):
                calls[0] += 1
                return {"target": target, "port": port, "protocol": protocol, "run": calls[0]}

            def _fake_parse(data, target, port, protocol, regions=None):
                is_v6 = ":" in target
                verdict = "gfw_blocked" if is_v6 else "ok"
                run = data["run"]
                return {
                    "target": target,
                    "port": port,
                    "protocol": protocol,
                    "verdict": verdict,
                    "verdict_label": verdict.upper(),
                    "verdict_desc": f"{'v6' if is_v6 else 'v4'}-desc-run-{run}",
                    "stats": {"success": 1, "cn_avg": 40.0 if not is_v6 else None, "global_avg": 120.0},
                    "results": [{"region": "hk" if not is_v6 else "de", "run": run}],
                }

            with (
                mock.patch.object(reach_monitor, "discover_host_targets", return_value={"ipv4": "1.2.3.4", "ipv6": "2001:db8::1"}),
                mock.patch.object(reach_monitor, "discover_host_open_ports", return_value=[443]),
                mock.patch.object(reach_monitor, "execute_globalping_measurement", side_effect=_fake_meas),
                mock.patch.object(reach_monitor, "parse_measurement_results", side_effect=_fake_parse),
            ):
                reach_monitor.perform_host_reach_check(conn, "h-ds")
                reach_monitor.perform_host_reach_check(conn, "h-ds")

            row = conn.execute("SELECT * FROM host_reachability WHERE host_id='h-ds'").fetchone()
            self.assertIsNotNone(row)
            self.assertEqual(row["verdict_desc"], "v4-desc-run-3")
            self.assertEqual(json.loads(row["results_json"]), [{"region": "hk", "run": 3}])
            self.assertEqual(row["verdict_desc_v6"], "v6-desc-run-4")
            self.assertEqual(json.loads(row["results_json_v6"]), [{"region": "de", "run": 4}])
        finally:
            conn.close()

    def test_reach_monitor_summary_caps_history_at_24_and_skips_repeat_ddl(self):
        conn = server.db()
        try:
            reach_monitor.init_db(conn)
            now = int(time.time())
            for host_id in ("h1", "h2"):
                conn.execute(
                    "INSERT INTO hosts(host_id,last_seen,agent_version,node_id,config_json) VALUES(?,?, '2.2.9', ?, '{}')",
                    (host_id, now, f"node-{host_id}"),
                )
                conn.execute(
                    "INSERT INTO host_reachability(host_id,target,port,protocol,verdict,verdict_label,verdict_desc,stats_json,results_json,checked_at) "
                    "VALUES(?, '1.2.3.4', 443, 'TCP', 'ok', 'OK', 'ok', '{}', '[]', ?)",
                    (host_id, now),
                )
                for i in range(30):
                    conn.execute(
                        "INSERT INTO host_reachability_history(host_id,target,port,protocol,verdict,stats_json,checked_at) "
                        "VALUES(?, '1.2.3.4', 443, 'TCP', 'ok', ?, ?)",
                        (host_id, json.dumps({"cn_avg": 10.0 + i, "global_avg": 50.0 + i}), now - 3000 + i * 60),
                    )
            conn.commit()
        finally:
            conn.close()

        sql_log: list[str] = []
        orig_db = server.db

        def _tracked_db():
            return _TrackingConn(orig_db(), sql_log)

        mini_app = FastAPI()
        reach_monitor.attach(mini_app, _tracked_db, server.verify_signature, server.signed_json_response)
        res = TestClient(mini_app).get("/api/v1/reachability/summary")
        self.assertEqual(res.status_code, 200)
        body = res.json()
        self.assertEqual(len(body["items"]), 2)
        for item in body["items"]:
            trend = item["trend_24h"]
            self.assertEqual(len(trend), 24)
            ts_list = [pt["ts"] for pt in trend]
            self.assertEqual(ts_list, sorted(ts_list))
            self.assertAlmostEqual(trend[0]["cn_ms"], 16.0)
            self.assertAlmostEqual(trend[-1]["cn_ms"], 39.0)
        self.assertFalse(any(stmt.startswith("EXECUTESCRIPT") for stmt in sql_log))
        self.assertTrue(any("ROW_NUMBER()" in stmt for stmt in sql_log))

    def test_security_routes_collect_sni_and_node_health_batched(self):
        now = int(time.time())
        conn = server.db()
        try:
            for i in range(6):
                hid = f"host-{i}"
                conn.execute(
                    "INSERT INTO hosts(host_id,last_seen,agent_version,node_id,config_json) VALUES(?,?,?,?, '{}')",
                    (hid, now, "2.2.8" if i % 2 == 0 else "2.2.9", f"n-{i}"),
                )
                conn.execute(
                    "INSERT INTO host_security(host_id,ts,payload_json) VALUES(?,?,?)",
                    (hid, now, json.dumps({"rfw_service_health": {"status": "stopped" if i == 0 else "active", "reason": "down"}})),
                )
                conn.execute(
                    "INSERT INTO reports(host_id,container_name,runtime,project,cpu_percent,mem_bytes,mem_percent,net_rx_bps,net_tx_bps,conn_count,podman_network_ok_v4,podman_network_ok_v6,ts,payload_json) "
                    "VALUES(?,'c1','podman','',1.0,100,1.0,10,10,1,1,1,?,?)",
                    (hid, now, json.dumps({"operations": {"auto_update": {"has_error": i == 1}}})),
                )
            conn.commit()
            sql_log: list[str] = []
            tracked = _TrackingConn(conn, sql_log)
            out = security_routes.collect_sni_and_node_health(tracked, now=now, stale_seconds=900, app_version="2.2.9")
            self.assertEqual(len(out["rfw_unhealthy_hosts"]), 1)
            self.assertEqual(out["rfw_unhealthy_hosts"][0]["host_id"], "host-0")
            self.assertEqual({x["host_id"] for x in out["auto_update_issues"]}, {"host-0", "host-1", "host-2", "host-4"})
            self.assertLessEqual(len(sql_log), 4)
        finally:
            conn.close()

    def test_operations_api_batched_traffic_upgrades_replays_and_inventory(self):
        now = int(time.time())
        month_start = int(ops.datetime.fromtimestamp(now, ops.TZ).replace(day=1, hour=0, minute=0, second=0, microsecond=0).timestamp())
        today_start = int((now + 28800) // 86400) * 86400 - 28800
        conn = server.db()
        try:
            for i in range(8):
                hid = f"h-{i}"
                ent = ops.identity(hid, "podman", "default", f"c-{i}")
                conn.execute(
                    "INSERT INTO hosts(host_id,last_seen,agent_version,node_id,config_json) VALUES(?,?,?,?, '{}')",
                    (hid, now, "2.2.9", f"n-{i}"),
                )
                conn.execute(
                    "INSERT INTO ops_hosts(node,host_id,ts,payload) VALUES(?,?,?,?)",
                    (f"n-{i}", hid, now, json.dumps({"managed_upgrade": True})),
                )
                conn.execute(
                    "INSERT INTO ops_meter(entity,host_id,runtime,project,name,ts,payload) VALUES(?,?,?,?,?,?,?)",
                    (ent, hid, "podman", "default", f"c-{i}", now, json.dumps({"baseline": 123, "ok": True})),
                )
                conn.execute(
                    "INSERT INTO ops_rollups(entity,period,bucket,samples,rx,tx,covered,gaps,estimated) VALUES(?,?,?,?,?,?,?,?,?)",
                    (ent, "day", month_start, 2, 100, 200, 120, 0, 0),
                )
                if today_start > month_start:
                    conn.execute(
                        "INSERT INTO ops_rollups(entity,period,bucket,samples,rx,tx,covered,gaps,estimated) VALUES(?,?,?,?,?,?,?,?,?)",
                        (ent, "day", today_start, 1, 30, 40, 60, 0, 0),
                    )
                conn.execute(
                    "INSERT INTO ops_service_inventory(entity,host_id,runtime,project,container_name,observed_at,inventory_state,complete_at,inventory_json) "
                    "VALUES(?,?,?,?,?,?,?,?,?)",
                    (ent, hid, "podman", "default", f"c-{i}", now, "complete", now, "[]"),
                )
                conn.execute(
                    "INSERT INTO reports(host_id,container_name,runtime,project,cpu_percent,mem_bytes,mem_percent,net_rx_bps,net_tx_bps,conn_count,podman_network_ok_v4,podman_network_ok_v6,ts,payload_json) "
                    "VALUES(?,?,'podman','default',1.0,100,1.0,10,10,1,1,1,?,?)",
                    (hid, f"c-{i}", now, json.dumps({"id": f"cid-{i}"})),
                )
                conn.execute(
                    "INSERT INTO container_user_notes(host_id,runtime,project,container_name,container_id,user_email,user_note,updated_at,updated_by) "
                    "VALUES(?,'podman','default',?,?,?,'note',?,'admin')",
                    (hid, f"c-{i}", f"cid-{i}", f"buyer-{i}@example.com", now),
                )
            conn.execute(
                "INSERT INTO ops_policies(entity,profile,payload,updated_at) VALUES(?,'web',?,?)",
                (ops.identity("h-0"), json.dumps({"bandwidth_mbps": 250}), now),
            )
            conn.execute(
                "INSERT INTO ops_upgrades(id,version,revision,status,created_at,payload) VALUES(1,'2.2.9',?,'done',?,?)",
                ("a" * 40, now, json.dumps({"attempts": {"h-0": 1}})),
            )
            cur = conn.execute(
                "INSERT INTO security_actions(alert_id,host_id,runtime,project,container_name,action_type,params_json,status,requested_by,created_at,updated_at) "
                "VALUES(0,'h-0','host','','__host__','managed_upgrade','{}','succeeded','admin',?,?)",
                (now, now),
            )
            conn.execute(
                "INSERT INTO ops_upgrade_nodes(campaign,host_id,action_id,status,previous_version) VALUES(1,'h-0',?,'succeeded','2.2.8')",
                (cur.lastrowid,),
            )
            for rid in range(1, 6):
                conn.execute(
                    "INSERT INTO ops_alert_replays(id,host_id,runtime,project,container_name,created_at,lookback_minutes,input_digest,report_count,assessment_json) "
                    "VALUES(?, 'h-0', 'podman', 'default', 'c-0', ?, 60, 'd', 1, '{}')",
                    (rid, now),
                )
                conn.execute(
                    "INSERT INTO ops_alert_feedback(replay_id,alert_id,host_id,runtime,project,container_name,source_ip,category,note,requested_by,created_at) "
                    "VALUES(?, NULL, 'h-0', 'podman', 'default', 'c-0', '1.1.1.1', 'false_positive', 'ok', 'admin', ?)",
                    (rid, now),
                )
            conn.commit()
        finally:
            conn.close()

        sql_log: list[str] = []
        orig_db = server.db

        def _tracked_db():
            return _TrackingConn(orig_db(), sql_log)

        with mock.patch.object(server, "db", side_effect=_tracked_db):
            t_res = self.client.get("/api/v1/ops/traffic", auth=self.admin_auth)
            t_queries = len(sql_log)
            sql_log.clear()
            u_res = self.client.get("/api/v1/ops/upgrades", auth=self.admin_auth)
            u_queries = len(sql_log)
            sql_log.clear()
            r_res = self.client.get("/api/v1/ops/alerts/replays", auth=self.admin_auth)
            r_queries = len(sql_log)
            sql_log.clear()
            s_res = self.client.get("/api/v1/ops/service-inventory", auth=self.admin_auth)
            s_queries = len(sql_log)

        self.assertEqual(t_res.status_code, 200)
        self.assertEqual(u_res.status_code, 200)
        self.assertEqual(r_res.status_code, 200)
        self.assertEqual(s_res.status_code, 200)

        t_items = t_res.json()["items"]
        self.assertEqual(len(t_items), 8)
        self.assertEqual(t_items[0]["policy"]["bandwidth_mbps"], 250)
        self.assertEqual(t_items[0]["month"]["rx"], 130 if today_start > month_start else 100)
        self.assertEqual(t_items[0]["today"]["rx"], 30 if today_start > month_start else 100)
        self.assertLessEqual(t_queries, 6)

        self.assertEqual(u_res.json()["progress"][0]["action"]["status"], "succeeded")
        self.assertLessEqual(u_queries, 8)

        self.assertEqual(len(r_res.json()["items"]), 5)
        self.assertEqual(len(r_res.json()["items"][0]["feedback"]), 1)
        self.assertLessEqual(r_queries, 4)

        self.assertEqual(len(s_res.json()["items"]), 8)
        self.assertEqual(s_res.json()["items"][0]["owner"]["user_email"], "buyer-0@example.com")
        self.assertLessEqual(s_queries, 8)

    def test_alert_service_batches_items_and_matches_single_item_rendering(self):
        now = int(time.time())
        conn = server.db()
        try:
            conn.execute(
                "INSERT INTO hosts(host_id,last_seen,agent_version,node_id,config_json) VALUES('h1', ?, '2.2.9', 'n1', '{}')",
                (now,),
            )
            for i in range(12):
                status = "resolved" if i % 3 == 0 else "remediated" if i % 3 == 1 else "active"
                cur = conn.execute(
                    "INSERT INTO security_alerts(fingerprint,host_id,runtime,project,container_name,alert_type,severity,title,message,value,threshold,first_seen,last_seen,occurrence_count,status,details_json) "
                    "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (f"fp-{i}", "h1", "podman", "default", f"c-{i}", "unauthorized_panel_pairing", "warning", f"title-{i}", "msg", 1, 1, now - 300, now - 10, 1, status, "{}"),
                )
                aid = cur.lastrowid
                act_cur = conn.execute(
                    "INSERT INTO security_actions(alert_id,host_id,runtime,project,container_name,action_type,params_json,status,requested_by,created_at,updated_at) "
                    "VALUES(?,'h1','podman','default',?,'remediate_panel_pairing','{}','succeeded','admin',?,?)",
                    (aid if i != 1 else 0, f"c-{i}", now - 200, now - 100),
                )
                conn.execute(
                    "INSERT INTO security_alert_decisions(alert_id,fingerprint,decision,requested_by,created_at) VALUES(?,?,?,?,?)",
                    (aid, f"fp-{i}", "resolve" if i % 3 == 0 else "deny", "admin", now - 50),
                )
                conn.execute(
                    "INSERT INTO security_alert_evidence(alert_id,action_id,captured_at,evidence_json) VALUES(?,?,?,?)",
                    (aid, act_cur.lastrowid, now - 40, json.dumps({"sample": i})),
                )
                if i % 3 == 1:
                    conn.execute(
                        "INSERT INTO buyer_checks(alert_id,episode,clean_samples,last_sample,state,verified_at) VALUES(?,?,?,?,?,?)",
                        (aid, now - 300, 2, now - 20, "verified", now - 20),
                    )
            conn.commit()
            rows = conn.execute("SELECT * FROM security_alerts ORDER BY last_seen DESC, id DESC").fetchall()
            expected = [server._security_alert_item(conn, r) for r in rows]
        finally:
            conn.close()

        sql_log: list[str] = []
        orig_db = server.db

        def _tracked_db():
            return _TrackingConn(orig_db(), sql_log)

        with mock.patch.object(server, "db", side_effect=_tracked_db):
            res = self.client.get("/api/v1/security/history?limit=100", auth=self.admin_auth)

        self.assertEqual(res.status_code, 200)
        got = res.json()["items"]
        self.assertEqual(got, expected)
        self.assertLessEqual(len(sql_log), 18)

    def test_app_process_report_action_result_history_and_retention_indexes(self):
        now = int(time.time())
        conn = server.db()
        try:
            conn.execute(
                "INSERT INTO hosts(host_id,last_seen,agent_version,node_id,config_json) VALUES('h1', ?, '2.2.9', 'n1', '{}')",
                (now,),
            )
            conn.execute(
                "INSERT INTO reports(host_id,container_name,runtime,project,cpu_percent,mem_bytes,mem_percent,net_rx_bps,net_tx_bps,conn_count,podman_network_ok_v4,podman_network_ok_v6,ts,payload_json) "
                "VALUES('h1','c1','podman','default',1.0,100,1.0,10,10,1,1,1,?,?)",
                (now, json.dumps({"_agent_version": "2.2.9", "tcp_rx_bps": 7.0})),
            )
            conn.commit()

            for idx_name, sql_query in (
                ("idx_ops_rollups_bucket", "EXPLAIN QUERY PLAN SELECT 1 FROM ops_rollups WHERE bucket < 100"),
                ("idx_reach_hist_checked_at", "EXPLAIN QUERY PLAN SELECT 1 FROM host_reachability_history WHERE checked_at < 100"),
                ("idx_security_actions_status_updated", "EXPLAIN QUERY PLAN SELECT 1 FROM security_actions WHERE status='succeeded' AND updated_at < 100"),
            ):
                plan = " ".join(str(r[3]) for r in conn.execute(sql_query).fetchall())
                self.assertIn(idx_name, plan, f"expected {idx_name} in {plan}")
        finally:
            conn.close()

        with mock.patch.object(server, "report_agent_version") as mock_rav:
            hist_res = self.client.get("/api/v1/history?host_id=h1&container_name=c1&runtime=podman&project=default", auth=self.admin_auth)
            self.assertEqual(hist_res.status_code, 200)
            mock_rav.assert_not_called()
            self.assertEqual(hist_res.json()["items"][0]["agent_version"], "2.2.9")
            self.assertEqual(hist_res.json()["items"][0]["tcp_rx_bps"], 7.0)

        sql_log: list[str] = []
        orig_db = server.db

        def _tracked_db():
            return _TrackingConn(orig_db(), sql_log)

        payload = {
            "host_id": "h1",
            "node_id": "n1",
            "timestamp": now,
            "agent_version": "2.2.9",
            "containers": [],
        }
        with mock.patch.object(server, "db", side_effect=_tracked_db):
            server._process_report_sync(payload, "1.2.3.4")
        self.assertIn("BEGIN IMMEDIATE", sql_log)

        # Verify /api/v1/actions/result uses BEGIN IMMEDIATE and closes DB before Telegram sync
        import hashlib, hmac
        conn = server.db()
        try:
            cur = conn.execute(
                "INSERT INTO security_actions(alert_id,host_id,runtime,project,container_name,action_type,params_json,status,requested_by,created_at,updated_at) "
                "VALUES(1,'h1','incus','default','c1','release_network_quarantine',?,'queued','admin',?,?)",
                (json.dumps({"expected_node_id": "n1", "instance_id": "inst-1"}), now, now),
            )
            aid = cur.lastrowid
            conn.commit()
        finally:
            conn.close()

        open_set: set[int] = set()
        sql_log.clear()

        def _tracked_open_db():
            return _TrackingConn(orig_db(), sql_log, open_set)

        observed_open_during_sync = []

        def _fake_sync(*args, **kwargs):
            observed_open_during_sync.append(len(open_set))

        req_body = json.dumps({"action_id": aid, "host_id": "h1", "node_id": "n1", "status": "succeeded", "message": "ok"}, separators=(",", ":")).encode("utf-8")
        stamp = str(int(time.time()))
        sig = hmac.new(b"perf-v3-secret", req_body + stamp.encode("utf-8"), hashlib.sha256).hexdigest()
        with (
            mock.patch.object(server, "db", side_effect=_tracked_open_db),
            mock.patch.object(server, "sync_configured_bot_alert_messages", side_effect=_fake_sync),
        ):
            act_res = self.client.post(
                "/api/v1/actions/result",
                content=req_body,
                headers={"X-Timestamp": stamp, "X-Signature": sig, "Content-Type": "application/json"},
            )
        self.assertEqual(act_res.status_code, 200)
        self.assertEqual(observed_open_during_sync, [0])
        self.assertIn("BEGIN IMMEDIATE", sql_log)
        self.assertEqual(len(open_set), 0)

    def test_post_http_writes_use_begin_immediate(self):
        now = int(time.time())
        conn = server.db()
        try:
            conn.execute(
                "INSERT OR REPLACE INTO system_settings(key,value,updated_at) VALUES('narwhal_api_key', 'buyer-test-token', ?)",
                (now,),
            )
            conn.execute(
                "INSERT INTO buyer_user_notices(id,alert_id,episode,host_id,runtime,project,container_name,subject,message,machine_id,user_id,requested_by,created_at,expires_at,container_id,telegram_status,banner_status,last_error,updated_at,attempts,due_at) "
                "VALUES('n-1',0,?,'h1','podman','default','c1','subj','body','m1','u1','admin',?,?,?,?,?,?,?,0,0)",
                (now, now, now + 3600, "", "queued", "none", "", now),
            )
            conn.commit()
        finally:
            conn.close()

        key_res = self.client.post(
            "/api/v1/ip-reputation/settings",
            json={"api_key": "a" * 32},
            auth=self.admin_auth,
        )
        self.assertEqual(key_res.status_code, 200)

        sql_log: list[str] = []
        orig_db = server.db

        def _tracked_db():
            return _TrackingConn(orig_db(), sql_log)

        with mock.patch.object(buyer_notifications, "target", return_value={"scope": "user", "machine_id": "m1", "user_id": "u1"}):
            buyer_notifications.work_user_notices(
                _tracked_db,
                now + 1,
                lambda *a, **kw: ("succeeded", 200),
            )
        begins = [i for i, stmt in enumerate(sql_log) if stmt == "BEGIN IMMEDIATE"]
        updates = [i for i, stmt in enumerate(sql_log) if stmt.startswith("UPDATE BUYER_USER_NOTICES SET TELEGRAM_STATUS=?")]
        self.assertGreaterEqual(len(begins), 2)
        self.assertTrue(updates and any(begins[1] < u for u in updates))

        sql_log.clear()
        conn = _TrackingConn(orig_db(), sql_log)
        try:
            with mock.patch.object(
                ip_reputation,
                "_query_provider",
                return_value={
                    "status": "checked",
                    "ip": "8.8.8.8",
                    "score": 0,
                    "total_reports": 0,
                    "distinct_users": 0,
                    "classification": "no_recent_reports",
                },
            ):
                ip_reputation.check_ip(conn, "8.8.8.8", lambda: Path(self.db_path), commerce.cipher, now=now + 10)
        finally:
            conn.close()
        begins = [i for i, stmt in enumerate(sql_log) if stmt == "BEGIN IMMEDIATE"]
        inserts = [i for i, stmt in enumerate(sql_log) if stmt.startswith("INSERT OR REPLACE INTO IP_REPUTATION_CACHE")]
        self.assertTrue(begins and inserts and begins[-1] < inserts[0])
