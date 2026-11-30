import importlib.util
import io
import json
import os
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock
from unittest.mock import patch

from server import connection_policy as connection_policy

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("narwhal_agent", ROOT / "client" / "agent.py")
assert SPEC and SPEC.loader
agent = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(agent)


class RuntimeDiscoveryTests(unittest.TestCase):
    def setUp(self):
        agent._podman_bin = None
        agent._container_bin = None
        agent._runtime_bins = None
        agent._disk_alert_cache = {}
        agent._disk_alert_cache_at = 0.0
        agent._warned_missing_bins.clear()

    @unittest.skipUnless(os.name == 'posix', 'Runman procfs adapter requires POSIX dirfd support')
    def test_runman_proc_snapshot_reads_generation_and_filesystem_space(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            proc = base / 'proc'
            proc.mkdir()
            root = base / 'rootfs'
            (root / 'etc').mkdir(parents=True)
            (root / 'data').mkdir()
            (proc / 'root').symlink_to(root, target_is_directory=True)
            (proc / 'stat').write_text('4242 (runman-init) S ' + ' '.join(['0'] * 18 + ['12345']) + '\n')
            (proc / 'status').write_text('Name:\trunman-init\nNSpid:\t4242 1\n')
            actual_open = os.open

            def local_open(path, *args, **kwargs):
                return actual_open(str(proc) if path == '/proc/4242' else path, *args, **kwargs)

            with mock.patch.object(agent.os, 'open', side_effect=local_open):
                snapshot = agent._runman_proc_snapshot(4242)
                (proc / 'status').write_text('Name:\trunman-init\nNSpid:\t99 1\n')
                mismatched = agent._runman_proc_snapshot(4242)
            self.assertEqual(snapshot['pid_start_ticks'], '12345')
            self.assertTrue(snapshot['container_fs_available'])
            self.assertGreaterEqual(snapshot['disk_used_bytes'], 0)
            self.assertGreater(snapshot['container_fs']['root']['total_bytes'], 0)
            self.assertGreater(snapshot['container_fs']['data']['total_bytes'], 0)
            self.assertEqual(mismatched['pid_start_ticks'], '')
            self.assertFalse(mismatched['container_fs_available'])

    def test_runman_report_uses_generation_scoped_cumulative_traffic(self):
        stable_id = '00000000-0000-0000-0000-000000000001'
        key = f'runman:{stable_id}:generation-1'
        agent._net_counters.pop(key, None)
        self.addCleanup(agent._net_counters.pop, key, None)
        container = {
            'id': stable_id, 'stable_id': stable_id, 'name': stable_id, 'instance_id': 'generation-1',
            'runtime': 'runman', 'status': 'running',
            'connection_metrics': {'valid': True, 'tcp_total': 7, 'total': 7},
            'runman_resources': {
                'cpu_percent': 1.0, 'mem_bytes': 1024, 'mem_limit_bytes': 4096,
                'traffic_counters_available': True, 'traffic_in_bytes': 1000, 'traffic_out_bytes': 500,
                'container_fs': {'root': {'total_bytes': 10000, 'avail_bytes': 7000}},
                'container_fs_available': True,
            },
        }
        with mock.patch.object(agent.time, 'time', return_value=1000):
            first = agent.collect_runman_report(container)
        self.assertEqual(first['net_rx_bps'], 0.0)
        self.assertEqual(first['traffic_counters']['rx'], 1000)
        self.assertEqual(first['conn_count'], 7)
        self.assertEqual(first['container_disk']['fs']['root'], {'total_bytes': 10000, 'avail_bytes': 7000})
        container['runman_resources']['traffic_in_bytes'] = 2000
        container['runman_resources']['traffic_out_bytes'] = 900
        with mock.patch.object(agent.time, 'time', return_value=1010):
            second = agent.collect_runman_report(container)
        self.assertEqual(second['net_rx_bps'], 100.0)
        self.assertEqual(second['net_tx_bps'], 40.0)

    @unittest.skipUnless(os.name == 'posix', 'Runman inventory uses a root-only Unix socket')
    def test_runman_udp_sockets_are_included_in_valid_connection_total(self):
        vm_id = '11111111-2222-3333-4444-555555555555'
        generation = 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee'
        payload = {
            'schema': 1,
            'items': [{
                'id': vm_id,
                'instance_id': generation,
                'running': True,
                'connection_metrics': {
                    'schema': 1, 'source': 'runman_proc_net', 'valid': True,
                    'epoch': generation, 'sampled_at': 100,
                    'tcp_established': 4, 'tcp_pending': 1, 'tcp_time_wait': 2,
                    'tcp_total': 7, 'udp_sockets': 3,
                },
            }],
        }
        response = mock.Mock(status=200)
        response.read.return_value = json.dumps(payload).encode('utf-8')
        connection = mock.Mock()
        connection.getresponse.return_value = response
        with mock.patch.object(agent.network_quarantine, '_UnixHTTP', return_value=connection), \
             mock.patch.object(agent.time, 'time', return_value=100):
            item = agent._runman_inventory_containers()[0]
            report = agent.collect_runman_report(item)
        metrics = report['security']['connection_metrics']
        self.assertTrue(metrics['valid'])
        self.assertEqual((metrics['tcp_total'], metrics['udp_sockets'], metrics['total']), (7, 3, 10))
        self.assertEqual(report['conn_count'], 10)
        self.assertIsNotNone(connection_policy.metrics(report, 100))

    @unittest.skipUnless(os.name == 'posix', 'Runman stop uses a root-only Unix socket')
    def test_runman_overload_stop_uses_exact_generation_api(self):
        vm_id = '11111111-2222-3333-4444-555555555555'
        generation = 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee'
        action = {
            'action_type': 'stop_container', 'runtime': 'runman',
            'project': 'default', 'container_name': vm_id,
            'params': {
                'reason': 'sustained_connection_overload', 'connection_count': 1600,
                'threshold': 1500, 'duration_seconds': 900,
                'required_duration_seconds': 900, 'expires_at': 2000,
                'metric_schema': 1, 'metric_epoch': generation,
                'instance_id': generation, 'metric_tcp_active': True,
            },
        }
        with mock.patch.object(agent.time, 'time', return_value=1000), \
             mock.patch.dict(agent._runman_instance_generations, {vm_id: generation}), \
             mock.patch.object(agent, 'get_runtime_bins', return_value={}), \
             mock.patch.object(agent.admission_guard, 'status', return_value=False), \
             mock.patch.object(agent, '_runman_stop_overload_request', return_value=(True, 'stopped')) as stop:
            self.assertEqual(agent.execute_security_action(action), (True, 'stopped'))
        stop.assert_called_once_with(vm_id, generation, 1500, True)

    @unittest.skipUnless(os.name == 'posix', 'Runman stop uses a root-only Unix socket')
    def test_runman_overload_stop_rejects_replaced_generation(self):
        vm_id = '11111111-2222-3333-4444-555555555555'
        generation = 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee'
        action = {
            'action_type': 'stop_container', 'runtime': 'runman',
            'project': 'default', 'container_name': vm_id,
            'params': {
                'reason': 'sustained_connection_overload', 'threshold': 1500,
                'duration_seconds': 900, 'required_duration_seconds': 900,
                'expires_at': 2000, 'metric_schema': 1,
                'metric_epoch': generation, 'instance_id': generation,
            },
        }
        with mock.patch.object(agent.time, 'time', return_value=1000), \
             mock.patch.dict(agent._runman_instance_generations, {vm_id: 'bbbbbbbb-cccc-4ddd-8eee-ffffffffffff'}), \
             mock.patch.object(agent, 'get_runtime_bins', return_value={}), \
             mock.patch.object(agent.admission_guard, 'status', return_value=False), \
             mock.patch.object(agent, '_runman_stop_overload_request') as stop:
            ok, message = agent.execute_security_action(action)
        self.assertFalse(ok)
        self.assertIn('generation', message)
        stop.assert_not_called()

    @unittest.skipUnless(os.name == 'posix', 'Runman stop uses a root-only Unix socket')
    def test_runman_stop_request_validates_readback(self):
        vm_id = '11111111-2222-3333-4444-555555555555'
        generation = 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee'
        response = mock.Mock(status=200)
        response.read.return_value = json.dumps({
            'ok': True, 'stopped': True, 'instance_id': generation,
            'current_connections': 1600,
        }).encode('utf-8')
        connection = mock.Mock()
        connection.getresponse.return_value = response
        with mock.patch.object(agent.network_quarantine, '_UnixHTTP', return_value=connection):
            ok, message = agent._runman_stop_overload_request(vm_id, generation, 1500, True)
        self.assertTrue(ok)
        self.assertIn('1600', message)
        method, path = connection.request.call_args.args[:2]
        payload = json.loads(connection.request.call_args.kwargs['body'])
        self.assertEqual((method, path), ('POST', '/v1/stop-overload'))
        self.assertEqual(payload['instance_id'], generation)
        self.assertEqual(payload['threshold'], 1500)
        self.assertTrue(payload['metric_tcp_active'])

    def test_runman_cpu_guard_process_sample_uses_generation_bound_exec(self):
        name = '00000000-0000-0000-0000-000000000001'
        generation = '00000000-0000-4000-8000-000000000002'
        with mock.patch.dict(agent._runman_instance_generations, {name: generation}), \
             mock.patch.object(agent, 'get_runtime_bins', return_value={'runman': 'runman'}), \
             mock.patch.object(agent, 'run', return_value='42\txray\t12.5\t1.0') as runner:
            sample = agent._sample_cpu_guard_process({
                'runtime': 'runman', 'runtime_bin': 'runman', 'name': name, 'project': 'default',
            })
        self.assertTrue(sample['available'])
        self.assertEqual(sample['process'], 'xray')
        self.assertEqual(sample['source'], 'container_proc_stat_delta')
        command = runner.call_args.args[0]
        self.assertEqual(command[0], agent._RUNMAN_EXEC_SENTINEL)
        self.assertEqual(command[1:3], [name, generation])

    def test_auto_discovers_all_available_runtimes(self):
        with mock.patch.dict(os.environ, {"CONTAINER_RUNTIMES": "auto"}, clear=False):
            with mock.patch.object(agent.shutil, "which", side_effect=lambda name: f"/usr/bin/{name}"), mock.patch.object(agent,"_is_containerized_runtime",return_value=False):
                self.assertEqual(
                    agent.get_runtime_bins(),
                    {"podman": "podman", "docker": "docker", "incus": "incus"},
                )

    def test_containerized_discovery_prefers_remote_podman(self):
        with mock.patch.dict(os.environ,{"CONTAINER_RUNTIMES":"auto"}), mock.patch.object(agent.shutil,"which",side_effect=lambda name:f"/usr/bin/{name}"), mock.patch.object(agent,"_is_containerized_runtime",return_value=True):
            self.assertEqual(agent.get_runtime_bins()["podman"],"podman-remote")

    def test_runtime_command_timeout_is_bounded_and_non_blocking(self):
        agent._warned_timeout_commands.clear()
        with mock.patch.dict(
            os.environ, {"RUNTIME_COMMAND_TIMEOUT_SECONDS": "7"}, clear=False
        ), mock.patch.object(
            agent.subprocess,
            "run",
            side_effect=agent.subprocess.TimeoutExpired(["incus", "list"], 7),
        ) as runner:
            self.assertEqual(agent.run(["incus", "list"]), "")
        self.assertEqual(runner.call_args.kwargs["timeout"], 7.0)
        self.assertIn("incus", agent._warned_timeout_commands)

    def test_explicit_runtime_subset_is_honored(self):
        with mock.patch.dict(os.environ, {"CONTAINER_RUNTIMES": "docker,incus"}, clear=False):
            with mock.patch.object(agent.shutil, "which", side_effect=lambda name: f"/usr/bin/{name}"):
                self.assertEqual(agent.get_runtime_bins(), {"docker": "docker", "incus": "incus"})

    def test_server_tls_verify_defaults_to_enabled(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            self.assertIs(agent.server_tls_verify(), True)

    def test_server_tls_verify_uses_configured_ca(self):
        with tempfile.NamedTemporaryFile() as ca_file:
            with mock.patch.dict(os.environ, {"SERVER_TLS_CA_FILE": ca_file.name}, clear=True):
                self.assertEqual(agent.server_tls_verify(), ca_file.name)

    def test_network_health_uses_host_routes_without_container_curl(self):
        def family_available(family):
            return family == agent.socket.AF_INET

        with mock.patch.object(
            agent, "_host_ip_family_available", side_effect=family_available
        ):
            self.assertEqual(agent.network_health([]), (True, False))

    def test_lists_oci_and_incus_containers_together(self):
        incus_payload = json.dumps(
            [
                {
                    "name": "web-incus",
                    "type": "container",
                    "status": "Running",
                    "project": "default",
                    "config": {"image.description": "Debian 13"},
                    "state": {"pid": 4321},
                }
            ]
        )

        def fake_run(cmd):
            if cmd[0] == "podman" and cmd[1] == "ps":
                return "p1|web-podman|alpine:latest\n"
            if cmd[0] == "docker" and cmd[1] == "ps":
                return "d1|web-docker|alpine:latest\n"
            if cmd[0] == "incus" and "list" in cmd:
                return incus_payload
            return ""

        env = {
            "MONITORED_IMAGE_PATTERNS": "alpine",
            "MONITORED_INCUS_PATTERNS": "*",
            "INCUS_PROJECT": "default",
        }
        with mock.patch.dict(os.environ, env, clear=False):
            with mock.patch.object(
                agent,
                "get_runtime_bins",
                return_value={"podman": "podman", "docker": "docker", "incus": "incus"},
            ), mock.patch.object(agent, "run", side_effect=fake_run):
                containers = agent.list_containers()

        self.assertEqual([x["runtime"] for x in containers], ["podman", "docker", "incus"])
        self.assertEqual(containers[-1]["pid"], "4321")
        self.assertEqual(containers[-1]["project"], "default")

    def test_incus_all_projects_are_discovered_in_one_bounded_list(self):
        payload = json.dumps(
            [
                {"name": "default-node", "type": "container", "status": "Running", "project": "default"},
                {"name": "tenant-node", "type": "container", "status": "Running", "project": "tenant-a"},
            ]
        )

        def fake_run(cmd):
            if cmd[:2] == ["incus", "list"]:
                self.assertIn("--all-projects", cmd)
                return payload
            return "[]"

        with mock.patch.dict(
            os.environ,
            {"INCUS_PROJECT": "all", "MONITORED_INCUS_PATTERNS": "*"},
            clear=False,
        ), mock.patch.object(agent, "run", side_effect=fake_run):
            containers = agent._incus_containers("incus")

        self.assertEqual([item["name"] for item in containers], ["default-node", "tenant-node"])
        self.assertEqual([item["project"] for item in containers], ["default", "tenant-a"])

    def test_wildcard_includes_panel_and_service_images(self):
        with mock.patch.object(
            agent,
            "run",
            return_value="x1|xboard-panel|ghcr.io/cedar2025/xboard:latest\nn1|node|custom/service:latest\n",
        ):
            containers = agent._oci_containers("docker", "docker", ["*"])
        self.assertEqual([item["name"] for item in containers], ["xboard-panel", "node"])

    def test_docker_notice_mode_creates_lightweight_report_and_info_alert(self):
        source = {"id": "d1", "name": "helper", "image": "helper:latest", "runtime": "docker"}
        fs = {"root": {"total_bytes": 1000, "avail_bytes": 400}}
        with mock.patch.object(agent, "collect_disk_alert", return_value={}), mock.patch.object(
            agent,
            "collect_container_disk_usage",
            return_value={"rw_bytes": 0, "rootfs_bytes": 0, "fs": fs},
        ) as disk_mock:
            report = agent.collect_docker_notice(source)
        with mock.patch.dict(os.environ, {"SECURITY_ACCESS_LOG_PATHS": ""}, clear=False):
            summary = agent.collect_security_summary([report], 60)
        self.assertEqual(report["monitor_mode"], "notice")
        self.assertTrue(report["security"]["notice_only"])
        self.assertEqual(report["container_disk"]["fs"]["root"]["total_bytes"], 1000)
        disk_mock.assert_called_once_with("helper", "docker", "", include_layer_size=False)
        self.assertEqual(summary["alerts"][0]["type"], "docker_container_notice")
        self.assertEqual(summary["alerts"][0]["severity"], "info")

    def test_docker_off_mode_omits_docker_from_discovery(self):
        with mock.patch.dict(os.environ, {"DOCKER_MONITOR_MODE": "off"}, clear=False), mock.patch.object(
            agent, "get_runtime_bins", return_value={"docker": "docker", "podman": "podman"}
        ), mock.patch.object(agent, "_oci_containers", return_value=[] ) as collect_mock:
            agent.list_containers()
        self.assertEqual(collect_mock.call_count, 1)
        self.assertEqual(collect_mock.call_args.args[0], "podman")

    def test_host_main_disk_falls_back_to_root_without_data_mount(self):
        df = "Filesystem 1024-blocks Used Available Capacity Mounted on\n/dev/vda1 1000 250 750 25% /\n"

        def exists(path):
            return False

        with mock.patch.object(agent.os.path, "exists", side_effect=exists), mock.patch.object(
            agent, "run", return_value=df
        ) as run_mock:
            disk = agent.collect_disk_alert()
        self.assertEqual(disk["data_requested_path"], "/")
        self.assertEqual(disk["data_mountpoint"], "/")
        self.assertEqual(disk["data_total_bytes"], 1000 * 1024)
        self.assertEqual(run_mock.call_args_list[-1].args[0], ["df", "-P", "/"])

    def test_host_main_disk_uses_data_when_present(self):
        root_df = "Filesystem 1024-blocks Used Available Capacity Mounted on\n/dev/vda1 1000 250 750 25% /\n"
        data_df = "Filesystem 1024-blocks Used Available Capacity Mounted on\n/dev/vdb1 2000 500 1500 25% /data\n"

        def exists(path):
            return path == "/data"

        def fake_run(cmd):
            return data_df if cmd[-1] == "/data" else root_df

        with mock.patch.object(agent.os.path, "exists", side_effect=exists), mock.patch.object(
            agent, "run", side_effect=fake_run
        ):
            disk = agent.collect_disk_alert()
        self.assertEqual(disk["data_requested_path"], "/data")
        self.assertEqual(disk["data_mountpoint"], "/data")
        self.assertEqual(disk["data_avail_bytes"], 1500 * 1024)


class IncusMetricsTests(unittest.TestCase):
    SAMPLE = """
# TYPE incus_cpu_seconds_total counter
incus_cpu_seconds_total{cpu="0",mode="user",name="c1",project="default",type="container"} 12.5
incus_cpu_seconds_total{cpu="0",mode="system",name="c1",project="default",type="container"} 2.5
incus_cpu_seconds_total{cpu="0",mode="idle",name="c1",project="default",type="container"} 100
incus_cpu_effective_total{name="c1",project="default",type="container"} 2
incus_memory_MemTotal_bytes{name="c1",project="default",type="container"} 1048576
incus_memory_MemAvailable_bytes{name="c1",project="default",type="container"} 262144
incus_network_receive_bytes_total{device="eth0",name="c1",project="default",type="container"} 1000
incus_network_receive_bytes_total{device="lo",name="c1",project="default",type="container"} 999
incus_network_transmit_bytes_total{device="eth0",name="c1",project="default",type="container"} 2000
incus_network_receive_packets_total{device="eth0",name="c1",project="default",type="container"} 10
incus_network_transmit_packets_total{device="eth0",name="c1",project="default",type="container"} 20
incus_cpu_seconds_total{cpu="0",mode="user",name="vm1",project="default",type="virtual-machine"} 999
"""

    def test_parses_and_sums_container_metrics(self):
        parsed = agent._parse_incus_metrics(self.SAMPLE)
        self.assertEqual(set(parsed), {("default", "c1")})
        item = parsed[("default", "c1")]
        self.assertEqual(item["cpu_seconds"], 15.0)
        self.assertEqual(item["effective_cpus"], 2)
        self.assertEqual(item["mem_total_bytes"], 1048576)
        self.assertEqual(item["mem_available_bytes"], 262144)
        self.assertEqual(item["mem_bytes"], 786432)
        self.assertEqual(item["net_rx_total_bytes"], 1000)
        self.assertEqual(item["net_tx_total_bytes"], 2000)
        self.assertEqual(item["net_rx_total_packets"], 10)
        self.assertEqual(item["net_tx_total_packets"], 20)

    def test_incus_stats_uses_total_minus_available_without_container_exec(self):
        snapshot = agent._parse_incus_metrics(self.SAMPLE)
        with mock.patch.object(agent, "_derive_cpu_percent", return_value=12.5), mock.patch.object(
            agent, "run"
        ) as run_mock:
            result = agent._incus_stats("incus", "c1", "default", snapshot)
        self.assertEqual(result["cpu_percent"], 12.5)
        self.assertEqual(result["cpu_effective_cpus"], 2)
        self.assertEqual(result["mem_bytes"], 786432)
        self.assertEqual(result["mem_limit_bytes"], 1048576)
        self.assertEqual(result["mem_percent"], 75.0)
        run_mock.assert_not_called()

    def test_oci_stats_keeps_memory_limit_and_calculates_percent(self):
        parsed = agent._parse_stats_json(
            json.dumps([{"CPUPerc": "1.25%", "MemUsage": "20MiB / 100MiB", "NetIO": "1MB / 2MB"}])
        )
        self.assertEqual(parsed["mem_bytes"], 20 * 1024 * 1024)
        self.assertEqual(parsed["mem_limit_bytes"], 100 * 1024 * 1024)
        self.assertEqual(parsed["mem_percent"], 20.0)

    def test_incus_exec_uses_argument_separator_and_project(self):
        self.assertEqual(
            agent._runtime_exec_cmd("incus", "c1", "df -P /", "prod"),
            ["incus", "--project", "prod", "exec", "c1", "--", "sh", "-lc", "df -P /"],
        )
        self.assertEqual(
            agent._runtime_exec_cmd("docker", "c1", "df -P /"),
            ["docker", "exec", "c1", "sh", "-lc", "df -P /"],
        )

    def test_incus_instance_pid_queries_project_in_url(self):
        payload = json.dumps({"metadata": {"pid": 592319}})
        with mock.patch.object(agent, "run", return_value=payload) as run_mock:
            pid = agent._incus_instance_pid("incus", "node 1", "prod/main")

        self.assertEqual(pid, 592319)
        run_mock.assert_called_once_with(
            ["incus", "query", "/1.0/instances/node%201/state?project=prod%2Fmain"]
        )


class SecurityTelemetryTests(unittest.TestCase):
    def setUp(self):
        agent._access_log_states.clear()
        agent._protocol_counters.clear()
        agent._geoip_country_cache.clear()

    def test_reads_protocol_counters_from_container_network_namespace(self):
        snmp = (
            "Tcp: ActiveOpens AttemptFails EstabResets OutRsts\n"
            "Tcp: 100 7 3 9\n"
            "Udp: OutDatagrams NoPorts InErrors\n"
            "Udp: 500 2 1\n"
        )
        with mock.patch("builtins.open", mock.mock_open(read_data=snmp)):
            counters = agent._read_protocol_counters(123)
        self.assertEqual(counters["Tcp_ActiveOpens"], 100)
        self.assertEqual(counters["Tcp_AttemptFails"], 7)
        self.assertEqual(counters["Udp_OutDatagrams"], 500)

    def test_reads_process_count_from_container_cgroup(self):
        with mock.patch("builtins.open", mock.mock_open(read_data="321\n")):
            self.assertEqual(agent._read_process_count_from_pid(123), 321)

    def test_socket_snapshot_attributes_inbound_and_outbound_processes(self):
        snapshot = (
            '@@SS_AVAILABLE@@\n'
            'tcp ESTAB 0 0 10.0.0.2:443 203.0.113.10:50123 users:(("nginx",pid=42,fd=8))\n'
            'tcp ESTAB 0 0 10.0.0.2:53000 198.51.100.20:443 users:(("curl",pid=88,fd=3))\n'
        )
        with mock.patch.object(agent, "run", return_value=snapshot):
            result = agent._collect_socket_process_details(
                "incus", "node1", "default", [443]
            )

        self.assertTrue(result["communication_detail_available"])
        self.assertEqual(
            [item["direction"] for item in result["communication_sockets"]],
            ["inbound", "outbound"],
        )
        inbound, outbound = result["communication_sockets"]
        self.assertEqual(inbound["origin"], "remote_peer")
        self.assertEqual(inbound["origin_confidence"], "probable")
        self.assertEqual(inbound["process_role"], "acceptor")
        self.assertEqual(inbound["direction_evidence"], "probable_local_listener_match")
        self.assertEqual(outbound["origin"], "local_process")
        self.assertEqual(outbound["origin_confidence"], "probable")
        self.assertEqual(outbound["process_role"], "initiator")
        self.assertEqual(outbound["direction_evidence"], "probable_established_non_listener")
        self.assertEqual(result["communication_processes"][0]["process"], "nginx")
        self.assertEqual(result["communication_processes"][0]["inbound_connections"], 1)

    def test_service_inventory_correlates_config_protocol_and_preserves_unknown_listeners(self):
        socket_security = {
            'connection_metrics': {'valid': True},
            'listening_ports': [443, 8443],
            'listening_endpoints': ['0.0.0.0:443', '[::]:443'],
            'udp_listening_ports': [443],
        }
        communication = {
            'communication_detail_available': True,
            'communication_snapshot_truncated': False,
            'service_listeners': [{
                'process': 'xray', 'pid': 120000, 'proto': 'tcp',
                'local': '0.0.0.0:443', 'port': 443, 'source': 'ss_process_owner',
            }],
        }
        configured = [{
            'process': 'xray', 'pid': 120000, 'protocol': 'vless',
            'port': 443, 'listen': '0.0.0.0', 'transports': ['tcp'],
        }]

        inventory, state = agent._build_service_inventory(socket_security, communication, configured)

        self.assertEqual(state, 'complete')
        tcp = next(item for item in inventory if item['proto'] == 'tcp' and item['port'] == 443)
        self.assertEqual(tcp['process'], 'xray')
        self.assertEqual(tcp['application_protocols'], ['vless'])
        self.assertEqual(tcp['application_protocol_evidence'], 'config_matches_live_pid_and_port')
        udp = next(item for item in inventory if item['proto'] == 'udp' and item['port'] == 443)
        self.assertNotIn('application_protocols', udp)
        fallback = next(item for item in inventory if item['proto'] == 'tcp' and item['port'] == 8443)
        self.assertEqual(fallback['process_attribution'], 'unavailable')
        self.assertEqual(fallback['source'], 'container_proc_net')

    def test_socket_origin_uses_tcp_handshake_state_and_listener_evidence(self):
        listeners = {443}
        self.assertEqual(
            agent._classify_socket_origin("tcp", "SYN-SENT", 53000, listeners),
            ("outbound", "local_process", "confirmed_syn_sent"),
        )
        self.assertEqual(
            agent._classify_socket_origin("tcp", "SYN-RECV", 443, listeners),
            ("inbound", "remote_peer", "confirmed_syn_recv"),
        )
        self.assertEqual(
            agent._classify_socket_origin("tcp", "ESTAB", 443, listeners),
            ("inbound", "remote_peer", "probable_local_listener_match"),
        )
        self.assertEqual(
            agent._classify_socket_origin("tcp", "ESTAB", 53000, listeners),
            ("outbound", "local_process", "probable_established_non_listener"),
        )
        self.assertEqual(
            agent._classify_socket_origin("udp", "ESTAB", 5353, {5353}),
            ("inbound", "remote_peer", "probable_connected_udp_listener_match"),
        )
        self.assertEqual(
            agent._classify_socket_origin("udp", "ESTAB", 53000, set()),
            ("outbound", "local_process", "probable_connected_udp_non_listener"),
        )

    def test_host_proc_socket_snapshot_discovers_listener_and_attributes_pid(self):
        tcp_table = """sl local_address rem_address st tx_queue tr tm->when retrnsmt uid timeout inode
0: 0200000A:01BB 00000000:0000 0A 00000000:00000000 00:00000000 00000000 1000 0 99
1: 0200000A:01BB 08080808:C350 01 00000000:00000000 00:00000000 00000000 1000 0 100
2: 0200000A:C350 01010101:01BB 01 00000000:00000000 00:00000000 00000000 1000 0 101
"""

        def read_table(path, _limit):
            if path.endswith("/tcp"):
                return tcp_table
            if path.endswith("/udp"):
                return (
                    "sl local_address rem_address st tx_queue tr tm->when retrnsmt uid timeout inode\n"
                    "0: 0200000A:14E9 00000000:0000 07 00000000:00000000 00:00000000 00000000 1000 0 102\n"
                )
            return "sl local_address rem_address st tx_queue tr tm->when retrnsmt uid timeout inode\n"

        def readlink(path):
            if path.endswith("/5"):
                return "socket:[99]"
            if path.endswith("/3"):
                return "socket:[100]"
            if path.endswith("/4"):
                return "socket:[101]"
            if path.endswith("/6"):
                return "socket:[102]"
            raise OSError("not a socket")

        with mock.patch.object(agent, "_read_host_proc_text", side_effect=read_table), \
             mock.patch.object(agent.os, "listdir", return_value=["3", "4", "5", "6"]), \
             mock.patch.object(agent.os, "readlink", side_effect=readlink):
            result = agent._collect_host_proc_socket_details(
                123, [{"host_pid": 123, "pid": 1, "process": "worker"}], [], 20,
                process_scope_complete=True,
            )

        self.assertEqual(
            [item["direction"] for item in result["communication_sockets"]],
            ["inbound", "outbound"],
        )
        self.assertEqual(result["communication_sockets"][0]["direction_evidence"], "probable_local_listener_match")
        self.assertEqual(result["communication_sockets"][1]["direction_evidence"], "probable_established_non_listener")
        self.assertEqual([item["pid"] for item in result["communication_sockets"]], [1, 1])
        self.assertEqual(result["service_listeners"], [{
            "process": "worker", "pid": 1, "proto": "tcp", "local": "10.0.0.2:443",
            "port": 443, "source": "host_proc_fd_inode",
        }, {
            "process": "worker", "pid": 1, "proto": "udp", "local": "10.0.0.2:5353",
            "port": 5353, "source": "host_proc_fd_inode",
        }])
        process = next(item for item in result["communication_processes"] if item["pid"] == 1)
        self.assertEqual(process["udp_socket_fd_references"], 1)
        self.assertTrue(result["socket_fd_attribution_complete"])
        self.assertTrue(result["listener_inventory_complete"])

    def test_host_proc_listener_inventory_requires_exact_process_generation(self):
        configured = [{
            "pid": 120, "process": "xray", "protocol": "vmess", "port": 443,
            "transports": ["tcp"],
        }]
        states = [{
            "pid": 120, "process": "xray", "state": "complete", "start_ticks": "900",
        }]
        host_process = {"host_pid": 3200, "pid": 120, "process": "xray", "start_ticks": "900"}
        listener = {
            "process": "xray", "pid": 120, "proto": "tcp", "local": "0.0.0.0:443",
            "port": 443, "source": "host_proc_fd_inode",
        }
        with mock.patch.object(
            agent, "_collect_host_proc_process_snapshot",
            return_value=({"scope_complete": True}, [host_process]),
        ), mock.patch.object(
            agent, "_collect_host_proc_socket_details",
            return_value={"listener_inventory_complete": True, "service_listeners": [listener]},
        ) as socket_scan:
            result = agent._collect_vmess_host_proc_listener_inventory(999, configured, states, [443])
        self.assertTrue(result["complete"])
        self.assertEqual(result["listeners"], [listener])
        socket_scan.assert_called_once()
        self.assertTrue(socket_scan.call_args.kwargs["process_scope_complete"])

        stale_process = {**host_process, "start_ticks": "901"}
        with mock.patch.object(
            agent, "_collect_host_proc_process_snapshot",
            return_value=({"scope_complete": True}, [stale_process]),
        ), mock.patch.object(agent, "_collect_host_proc_socket_details") as socket_scan:
            result = agent._collect_vmess_host_proc_listener_inventory(999, configured, states, [443])
        self.assertFalse(result["complete"])
        self.assertEqual(result["reason"], "candidate_process_owner_unverified")
        socket_scan.assert_not_called()

    def test_complete_proc_inventory_confirms_only_vmess_process_in_service_rows(self):
        inventory, state = agent._build_service_inventory(
            {"connection_metrics": {"valid": True}, "listening_ports": [], "udp_listening_ports": []},
            {
                "communication_detail_available": True,
                "communication_snapshot_truncated": False,
                "service_listeners": [{
                    "process": "xray", "pid": 120, "proto": "tcp",
                    "local": "0.0.0.0:443", "port": 443, "source": "host_proc_fd_inode",
                }],
            },
            [{"pid": 120, "process": "xray", "protocol": "vmess", "port": 443,
              "transports": ["tcp"]}],
            [{"pid": 120, "process": "xray", "state": "complete", "start_ticks": "900"}],
        )
        self.assertEqual(state, "complete")
        vmess = next(item for item in inventory if item["proto"] == "tcp" and item["port"] == 443)
        self.assertEqual(vmess["application_protocols"], ["vmess"])
        self.assertTrue(vmess["vmess_process_scan_complete"])

    def test_conntrack_restores_original_sources_hidden_by_incus_proxy(self):
        entries = []
        for suffix in range(1, 12):
            parsed = agent._parse_conntrack_line(
                f"ipv4 2 tcp 6 431999 ESTABLISHED src=8.8.8.{suffix} "
                "dst=9.9.9.9 sport=50000 dport=18443 "
                f"src=9.9.9.9 dst=8.8.8.{suffix} sport=18443 dport=50000 [ASSURED]"
            )
            self.assertIsNotNone(parsed)
            entries.append(parsed)
        security = {
            "container_ips": ["10.91.0.2"],
            "inbound_unique_ips": 1,
            "inbound_top_ips": [{"ip": "10.91.0.1", "connections": 11}],
        }
        agent._apply_host_conntrack_security(
            security,
            {"available": True, "snapshot_count": 11, "entries": entries},
            ["10.91.0.2"],
            [
                {
                    "source": "incus-proxy",
                    "listen": "tcp:0.0.0.0:18443",
                    "target": "tcp:10.91.0.2:443",
                }
            ],
        )
        self.assertEqual(security["inbound_ip_observation"], "host_conntrack")
        self.assertEqual(security["inbound_unique_ips"], 11)
        self.assertEqual(security["inbound_public_flows"][0]["container_port"], 443)

    def test_conntrack_source_signals_distinguish_probe_clues_without_claiming_attack(self):
        lines = [
            "ipv4 2 tcp 6 431999 ESTABLISHED src=8.8.8.8 dst=10.91.0.2 sport=50000 dport=443 "
            "src=10.91.0.2 dst=8.8.8.8 sport=443 dport=50000 packets=8 bytes=900 packets=6 bytes=700 [ASSURED]",
            "ipv4 2 tcp 6 20 SYN_SENT src=8.8.8.8 dst=10.91.0.2 sport=50001 dport=22 "
            "src=10.91.0.2 dst=8.8.8.8 sport=22 dport=50001 [UNREPLIED] packets=1 bytes=60 packets=0 bytes=0",
            "ipv4 2 tcp 6 20 SYN_SENT src=8.8.8.8 dst=10.91.0.2 sport=50002 dport=80 "
            "src=10.91.0.2 dst=8.8.8.8 sport=80 dport=50002 [UNREPLIED] packets=1 bytes=60 packets=0 bytes=0",
            "ipv4 2 tcp 6 20 SYN_SENT src=8.8.8.8 dst=10.91.0.2 sport=50003 dport=8080 "
            "src=10.91.0.2 dst=8.8.8.8 sport=8080 dport=50003 [UNREPLIED] packets=1 bytes=60 packets=0 bytes=0",
            "ipv4 2 tcp 6 20 SYN_RECV src=8.8.8.8 dst=10.91.0.2 sport=50004 dport=8443 "
            "src=10.91.0.2 dst=8.8.8.8 sport=8443 dport=50004 packets=1 bytes=60 packets=1 bytes=60",
        ]
        entries = [agent._parse_conntrack_line(line) for line in lines]
        self.assertEqual(entries[0]["tcp_state"], "ESTABLISHED")
        self.assertEqual(entries[0]["original_packets"], 8)
        self.assertEqual(entries[0]["reply_packets"], 6)
        self.assertTrue(entries[1]["unreplied"])
        security = {"container_ips": ["10.91.0.2"]}
        agent._apply_host_conntrack_security(
            security,
            {"entries": entries},
            ["10.91.0.2"],
            [{"listen": "tcp:0.0.0.0:18443", "target": "tcp:10.91.0.2:443"}],
        )
        signal = security["inbound_source_signals"][0]
        self.assertEqual(signal["ip"], "8.8.8.8")
        self.assertEqual(signal["tcp_established_flows"], 1)
        self.assertEqual(signal["tcp_unreplied_flows"], 3)
        self.assertEqual(signal["tcp_handshake_pending_flows"], 1)
        self.assertEqual(signal["classification"], "possible_multiport_probe")
        self.assertEqual(signal["scope"], "single_conntrack_snapshot")
        self.assertEqual(signal["evidence_sources"], ["host_conntrack"])

    def test_proxy_socket_source_is_marked_as_host_snapshot_not_conntrack(self):
        security = {"container_ips": ["10.91.0.2"]}
        agent._apply_host_conntrack_security(
            security,
            {
                "available": False,
                "entries": [{
                    "proto": "tcp", "evidence_source": "host_proxy_socket",
                    "tcp_state": "ESTABLISHED", "unreplied": False,
                    "original_packets": 1, "reply_packets": 1,
                    "original_src": "8.8.8.8", "original_dst": "9.9.9.9",
                    "original_sport": 51000, "original_dport": 18443,
                    "reply_src": "9.9.9.9", "reply_dst": "8.8.8.8",
                    "reply_sport": 18443, "reply_dport": 51000,
                }],
                "nat_mappings": [{
                    "proto": "tcp", "host": "9.9.9.9", "public_port": 18443,
                    "target_host": "10.91.0.2", "container_port": 443,
                }],
            },
            ["10.91.0.2"],
            [],
        )

        signal = security["inbound_source_signals"][0]
        self.assertEqual(signal["ip"], "8.8.8.8")
        self.assertEqual(signal["evidence_sources"], ["host_proxy_socket"])
        self.assertEqual(signal["scope"], "single_host_network_snapshot")

    def test_port_aggregate_sources_are_not_mislabeled_as_exact_socket_attribution(self):
        communication = {
            "communication_sockets": [
                {
                    "direction": "inbound",
                    "local": "10.91.0.2:443",
                    "remote": "10.91.0.1:50000",
                    "process": "nginx",
                    "pid": 42,
                    "direction_evidence": "probable_local_listener_match",
                    "origin_confidence": "probable",
                }
            ],
            "communication_processes": [{"process": "nginx", "pid": 42}],
            "service_listeners": [{"process": "nginx", "pid": 42, "port": 443}],
        }
        agent._enrich_communication_with_original_sources(
            communication,
            [
                {
                    "remote_ip": "8.8.8.8",
                    "container_port": 443,
                    "connections": 3,
                }
            ],
        )
        process = communication["communication_processes"][0]
        socket = communication["communication_sockets"][0]
        self.assertNotIn("original_inbound_unique_ips", process)
        self.assertNotIn("original_remote_ips", socket)
        self.assertEqual(socket["direction_evidence"], "probable_local_listener_match")
        self.assertEqual(socket["origin_confidence"], "probable")
        self.assertEqual(communication["inbound_port_evidence"][0]["source_ips"], ["8.8.8.8"])
        self.assertEqual(communication["inbound_port_evidence"][0]["connections"], 3)
        self.assertEqual(communication["inbound_port_evidence"][0]["process_listeners"], [{"pid": 42, "process": "nginx"}])
        self.assertEqual(communication["inbound_port_evidence"][0]["correlation_scope"], "container_port_aggregate")
        self.assertEqual(communication["inbound_port_evidence"][0]["confidence"], "port_correlated")
        self.assertFalse(communication["inbound_port_evidence"][0]["exact_socket_match"])

    def test_conntrack_five_tuple_confirms_local_initiator_and_remote_acceptor(self):
        communication = {
            "communication_sockets": [
                {
                    "proto": "tcp", "state": "established", "direction": "outbound",
                    "local": "10.91.0.2:53000", "remote": "8.8.8.8:443",
                    "remote_ip": "8.8.8.8", "process": "curl", "pid": 88,
                    "origin_confidence": "probable", "direction_evidence": "probable_established_non_listener",
                },
                {
                    "proto": "tcp", "state": "established", "direction": "inbound",
                    "local": "10.91.0.2:443", "remote": "1.1.1.1:50123",
                    "remote_ip": "1.1.1.1", "process": "nginx", "pid": 42,
                    "origin_confidence": "probable", "direction_evidence": "probable_local_listener_match",
                },
            ]
        }
        entries = [
            {
                "proto": "tcp", "original_src": "10.91.0.2", "original_sport": 53000,
                "original_dst": "8.8.8.8", "original_dport": 443,
                "reply_src": "8.8.8.8", "reply_sport": 443,
                "reply_dst": "10.91.0.2", "reply_dport": 53000,
            },
            {
                "proto": "tcp", "original_src": "1.1.1.1", "original_sport": 50123,
                "original_dst": "203.0.113.9", "original_dport": 18443,
                "reply_src": "10.91.0.2", "reply_sport": 443,
                "reply_dst": "1.1.1.1", "reply_dport": 50123,
            },
        ]

        counts = agent._enrich_communication_with_conntrack_origins(communication, entries)
        outbound, inbound = communication["communication_sockets"]
        self.assertEqual(counts, {"matched_outbound": 1, "matched_inbound": 1, "ambiguous": 0})
        self.assertEqual((outbound["direction"], outbound["origin_confidence"], outbound["process_role"]), ("outbound", "confirmed", "initiator"))
        self.assertEqual(outbound["direction_evidence"], "confirmed_conntrack_original_initiator")
        self.assertEqual((inbound["direction"], inbound["origin_confidence"], inbound["process_role"]), ("inbound", "confirmed", "acceptor"))
        self.assertEqual(inbound["original_remote_ips"], ["1.1.1.1"])

    def test_conntrack_attribution_requires_matching_protocol_and_both_ports(self):
        communication = {
            "communication_sockets": [
                {
                    "proto": "tcp", "state": "established", "direction": "outbound",
                    "local": "10.91.0.2:53000", "remote": "8.8.8.8:444",
                    "remote_ip": "8.8.8.8", "pid": 88,
                    "origin_confidence": "probable", "direction_evidence": "probable_established_non_listener",
                }
            ]
        }
        entry = {
            "proto": "tcp", "original_src": "10.91.0.2", "original_sport": 53000,
            "original_dst": "8.8.8.8", "original_dport": 443,
            "reply_src": "8.8.8.8", "reply_sport": 443,
            "reply_dst": "10.91.0.2", "reply_dport": 53000,
        }

        counts = agent._enrich_communication_with_conntrack_origins(communication, [entry])
        item = communication["communication_sockets"][0]
        self.assertEqual(counts["matched_outbound"], 0)
        self.assertEqual(item["origin_confidence"], "probable")
        self.assertEqual(item["direction_evidence"], "probable_established_non_listener")

    def test_host_proxy_socket_leg_cannot_claim_exact_container_socket_origin(self):
        communication = {
            "communication_sockets": [{
                "proto": "tcp", "state": "established", "direction": "inbound",
                "local": "10.91.0.2:443", "remote": "10.91.0.1:52000",
                "remote_ip": "10.91.0.1", "pid": 42,
                "origin_confidence": "probable", "direction_evidence": "probable_local_listener_match",
            }]
        }
        synthetic_proxy_leg = {
            "proto": "tcp", "evidence_source": "host_proxy_socket",
            "original_src": "8.8.8.8", "original_sport": 51000,
            "original_dst": "203.0.113.9", "original_dport": 18443,
            "reply_src": "9.9.9.9", "reply_sport": 18443,
            "reply_dst": "8.8.8.8", "reply_dport": 51000,
        }

        counts = agent._enrich_communication_with_conntrack_origins(communication, [synthetic_proxy_leg])
        item = communication["communication_sockets"][0]
        self.assertEqual(counts, {"matched_outbound": 0, "matched_inbound": 0, "ambiguous": 0})
        self.assertEqual(item["origin_confidence"], "probable")
        self.assertEqual(item["direction_evidence"], "probable_local_listener_match")

    def test_host_proc_fallback_fills_missing_socket_process_owner(self):
        communication = {
            "communication_sockets": [{
                "proto": "tcp", "state": "ESTAB", "direction": "outbound",
                "local": "10.91.0.2:53000", "remote": "8.8.8.8:443",
                "remote_ip": "8.8.8.8", "process": "unknown", "pid": 0,
                "process_attribution": "unavailable",
            }],
            "communication_processes": [],
        }
        fallback = {
            "communication_sockets": [{
                "proto": "tcp", "state": "established", "direction": "outbound",
                "local": "10.91.0.2:53000", "remote": "8.8.8.8:443",
                "remote_ip": "8.8.8.8", "process": "curl", "pid": 88,
            }]
        }

        agent._merge_socket_process_attribution(communication, fallback)
        self.assertEqual(communication["communication_sockets"][0]["process"], "curl")
        self.assertEqual(communication["communication_sockets"][0]["pid"], 88)
        self.assertEqual(communication["communication_sockets"][0]["process_attribution_source"], "host_proc_fd_inode")
        self.assertTrue(communication["process_attribution_available"])

    def test_private_proxy_gateway_is_not_counted_as_public_source(self):
        entry = agent._parse_conntrack_line(
            "ipv4 2 tcp 6 431999 ESTABLISHED src=10.91.0.1 dst=10.91.0.5 "
            "sport=50000 dport=22 src=10.91.0.5 dst=10.91.0.1 sport=22 dport=50000"
        )
        security = {"container_ips": ["10.91.0.5"], "inbound_unique_ips": 1}
        agent._apply_host_conntrack_security(
            security,
            {"available": True, "snapshot_count": 1, "entries": [entry]},
            ["10.91.0.5"],
            [],
        )
        self.assertEqual(security["inbound_unique_ips"], 1)
        self.assertEqual(security.get("inbound_ip_observation"), None)

    def test_host_nat_rule_links_outer_proxy_connection_to_container(self):
        conntrack_line = (
            "ipv4 2 tcp 6 431999 ESTABLISHED src=8.8.4.4 dst=9.9.9.9 "
            "sport=50000 dport=18443 src=9.9.9.9 dst=8.8.4.4 sport=18443 dport=50000"
        )
        ip_output = '[{"addr_info":[{"local":"9.9.9.9","scope":"global"}]}]'
        nat_output = (
            "-A PREROUTING -d 9.9.9.9/32 -p tcp --dport 18443 "
            "-j DNAT --to-destination 10.91.0.5:443"
        )
        with mock.patch("builtins.open", side_effect=FileNotFoundError), mock.patch.object(
            agent,
            "run",
            side_effect=[conntrack_line, ip_output, nat_output],
        ):
            snapshot = agent._collect_host_conntrack_snapshot()
        security = {"container_ips": ["10.91.0.5"], "inbound_unique_ips": 0}
        agent._apply_host_conntrack_security(
            security,
            snapshot,
            ["10.91.0.5"],
            [],
        )
        self.assertEqual(security["inbound_ip_observation"], "host_conntrack")
        self.assertEqual(security["inbound_unique_ips"], 1)
        self.assertEqual(security["inbound_public_flows"][0]["container_port"], 443)

    def test_incus_network_forward_ports_become_container_mappings(self):
        agent._incus_forward_cache.clear()
        networks = '[{"name":"incusbr0","managed":true}]'
        forwards = json.dumps(
            [
                {
                    "listen_address": "9.9.9.9",
                    "config": {},
                    "ports": [
                        {
                            "protocol": "tcp",
                            "listen_port": "18080,18443",
                            "target_address": "10.91.0.5",
                            "target_port": "80,443",
                        }
                    ],
                }
            ]
        )
        with mock.patch.object(agent, "run", side_effect=[networks, forwards]):
            mappings = agent._incus_network_forward_mappings("incus", "default")
        self.assertEqual(len(mappings), 2)
        self.assertEqual(mappings[0]["listen"], "tcp:9.9.9.9:18080")
        self.assertEqual(mappings[1]["target"], "tcp:10.91.0.5:443")

    def test_unique_host_proxy_pid_links_public_socket_to_container(self):
        snapshot = (
            'tcp LISTEN 0 128 9.9.9.9:18443 0.0.0.0:* users:(("socat",pid=100,fd=3))\n'
            'tcp ESTAB 0 0 9.9.9.9:18443 8.8.8.8:50000 users:(("socat",pid=100,fd=4))\n'
            'tcp ESTAB 0 0 10.91.0.1:40000 10.91.0.5:443 users:(("socat",pid=100,fd=5))\n'
        )
        conntrack = {"entries": [], "nat_mappings": []}
        containers = [
            {
                "runtime": "incus",
                "name": "node1",
                "network_addresses": ["10.91.0.5"],
            }
        ]
        with mock.patch.object(agent, "run", return_value=snapshot):
            agent._augment_conntrack_with_host_proxy_sockets(conntrack, containers)
        security = {"container_ips": ["10.91.0.5"], "inbound_unique_ips": 0}
        agent._apply_host_conntrack_security(
            security,
            conntrack,
            ["10.91.0.5"],
            [],
        )
        self.assertEqual(conntrack["host_proxy_matched_connections"], 1)
        self.assertEqual(security["inbound_unique_ips"], 1)
        self.assertEqual(security["inbound_public_flows"][0]["container_port"], 443)

    def test_proc_ipv6_decoder_normalizes_ipv4_mapped_address(self):
        self.assertEqual(
            agent._decode_proc_addr("0000000000000000FFFF000006005B0A", is_v6=True),
            "10.91.0.6",
        )
        self.assertEqual(
            agent._parse_socket_endpoint("[::ffff:113.118.70.81]:31022"),
            ("113.118.70.81", 31022),
        )

    def test_audits_podman_and_incus_isolation_risks(self):
        oci = agent._oci_security_risks(
            {
                "HostConfig": {"Privileged": True, "CapAdd": ["SYS_ADMIN"], "NetworkMode": "host"},
                "Mounts": [{"Source": "/", "Destination": "/host"}],
            }
        )
        incus = agent._incus_security_risks(
            {
                "config": {"security.privileged": "true", "security.nesting": "true"},
                "expanded_devices": {"host-root": {"type": "disk", "source": "/", "path": "/host"}},
            }
        )
        self.assertIn("oci_privileged", {item["code"] for item in oci})
        self.assertIn("oci_sensitive_mount", {item["code"] for item in oci})
        self.assertIn("incus_privileged", {item["code"] for item in incus})
        self.assertIn("incus_sensitive_mount", {item["code"] for item in incus})
        oci_exposure = agent._oci_network_exposure(
            {
                "NetworkSettings": {
                    "Ports": {"8080/tcp": [{"HostIp": "0.0.0.0", "HostPort": "32001"}]}
                }
            }
        )
        incus_exposure = agent._incus_network_exposure(
            {
                "expanded_devices": {
                    "web": {
                        "type": "proxy",
                        "listen": "tcp:0.0.0.0:32002",
                        "connect": "tcp:127.0.0.1:8080",
                    }
                }
            }
        )
        self.assertEqual(oci_exposure[0]["listen"], "0.0.0.0:32001")
        self.assertEqual(oci_exposure[0]["target"], "8080/tcp")
        self.assertEqual(incus_exposure[0]["listen"], "tcp:0.0.0.0:32002")
        self.assertEqual(incus_exposure[0]["target"], "tcp:127.0.0.1:8080")

    def test_detects_panel_pairing_without_returning_api_keys(self):
        commands = []

        def fake_run(cmd):
            commands.append(cmd[-1])
            if "ps -eo pid=,stat=,comm=,args=" in cmd[-1]:
                return "123 S xboard-node xboard-node --config /etc/xboard-node/config.yml\n"
            return (
                "@@FILE:/etc/xboard-node/config.yml\n"
                "https://panel.example.net/api\n"
                "@@KEY:ApiHost\n@@KEY:ApiKey\n@@KEY:NodeID\n@@ENV\n"
            )

        env = {
            "SECURITY_PANEL_PROCESS_PATTERNS": "xboard-node,xrayr",
            "SECURITY_PANEL_CONFIG_PATHS": "/etc/xboard-node/config.yml",
            "SECURITY_ALLOWED_PANEL_DOMAINS": "trusted.example.com",
        }
        with mock.patch.dict(os.environ, env, clear=False), mock.patch.object(agent, "run", side_effect=fake_run):
            result = agent.collect_panel_pairing_indicators("node", "podman")
        self.assertTrue(result["detected"])
        self.assertEqual(result["panel_domains"], ["panel.example.net"])
        self.assertEqual(result["unapproved_domains"], ["panel.example.net"])
        self.assertEqual(
            result["process_matches"],
            [{"pid": 123, "pattern": "xboard-node", "process": "xboard-node"}],
        )
        self.assertNotIn("secret", json.dumps(result))
        evidence_command = next(item for item in commands if "scan_panel_env" in item)
        self.assertIn("env_scan_max=32", evidence_command)
        self.assertIn("for pid in 123", evidence_command)
        self.assertEqual(evidence_command.count('dd if="$f"'), 1)
        self.assertTrue(agent._panel_domain_allowed("api.trusted.example.com", ["trusted.example.com"]))
        self.assertFalse(agent._panel_domain_allowed("trusted.example.com.evil.test", ["trusted.example.com"]))

    def test_geoip_uses_local_results_before_batched_https(self):
        with mock.patch.object(
            agent,
            "_geoip_local_country_batch",
            return_value={"1.1.1.1": "AU"},
        ) as local_lookup, mock.patch.object(
            agent,
            "_geoip_https_country_batch",
            return_value={"8.8.8.8": "US"},
        ) as https_lookup:
            result = agent._geoip_country_batch({"1.1.1.1": 2, "8.8.8.8": 3})
        local_lookup.assert_called_once_with(["1.1.1.1", "8.8.8.8"])
        https_lookup.assert_called_once_with(["8.8.8.8"])
        self.assertEqual(
            {item["country"]: item["connections"] for item in result},
            {"AU": 2, "US": 3},
        )

    def test_geoip_https_is_encrypted_batched_and_cache_is_bounded(self):
        response = mock.Mock()
        response.json.return_value = [
            {"ip": "1.1.1.1", "country": "AU"},
            {"ip": "8.8.8.8", "country": "US"},
        ]
        with mock.patch.dict(
            os.environ,
            {
                "GEOIP_HTTPS_ENDPOINT": "https://api.country.is/",
                "GEOIP_CACHE_MAX_ENTRIES": "100",
            },
            clear=False,
        ), mock.patch.object(agent.requests, "post", return_value=response) as post:
            resolved = agent._geoip_https_country_batch(["1.1.1.1", "8.8.8.8"])
            for index in range(110):
                agent._geoip_cache_put(f"203.0.113.{index}", "UN", float(index))
        self.assertEqual(resolved, {"1.1.1.1": "AU", "8.8.8.8": "US"})
        self.assertEqual(post.call_args.args[0], "https://api.country.is/")
        self.assertEqual(post.call_args.kwargs["json"], ["1.1.1.1", "8.8.8.8"])
        self.assertLessEqual(len(agent._geoip_country_cache), 100)

    def test_geoip_never_sends_private_ips_to_external_services(self):
        with mock.patch.object(
            agent, "_geoip_local_country_batch"
        ) as local_lookup, mock.patch.object(
            agent, "_geoip_https_country_batch"
        ) as https_lookup:
            result = agent._geoip_country_batch({"10.0.0.8": 4})
        local_lookup.assert_not_called()
        https_lookup.assert_not_called()
        self.assertEqual(result, [{"country": "UN", "connections": 4, "ip_count": 1}])

    def test_panel_detection_ignores_zombie_processes(self):
        def fake_run(cmd):
            if "ps -eo pid=,stat=,comm=,args=" in cmd[-1]:
                return "456 Z v2bx [v2bx] <defunct>\n"
            return "@@ENV\n"

        with mock.patch.dict(
            os.environ,
            {"SECURITY_PANEL_PROCESS_PATTERNS": "v2bx", "SECURITY_PANEL_CONFIG_PATHS": ""},
            clear=False,
        ), mock.patch.object(agent, "run", side_effect=fake_run):
            result = agent.collect_panel_pairing_indicators("node", "incus")
        self.assertFalse(result["detected"])
        self.assertEqual(result["process_matches"], [])

    def test_panel_detection_does_not_treat_config_path_as_process(self):
        def fake_run(cmd):
            if "ps -eo pid=,stat=,comm=,args=" in cmd[-1]:
                return "789 S cat cat /etc/V2bX/config.json\n"
            return "@@ENV\n"

        with mock.patch.dict(
            os.environ,
            {"SECURITY_PANEL_PROCESS_PATTERNS": "v2bx", "SECURITY_PANEL_CONFIG_PATHS": ""},
            clear=False,
        ), mock.patch.object(agent, "run", side_effect=fake_run):
            result = agent.collect_panel_pairing_indicators("node", "incus")
        self.assertFalse(result["detected"])

    def test_persistent_panel_allowlist_merges_exact_domains(self):
        with tempfile.TemporaryDirectory() as tmp:
            policy = str(Path(tmp) / "allowlist.json")
            env = {
                "SECURITY_ALLOWED_PANEL_DOMAINS": "trusted.example.com",
                "SECURITY_PANEL_ALLOWLIST_FILE": policy,
            }
            with mock.patch.dict(os.environ, env, clear=False):
                merged = agent.add_allowed_panel_domains(["panel.example.net"])
                self.assertEqual(merged, ["panel.example.net", "trusted.example.com"])
                self.assertEqual(agent._configured_allowed_panel_domains(), merged)
                if os.name != "nt":
                    self.assertEqual(Path(policy).stat().st_mode & 0o777, 0o600)

    def test_panel_remediation_executes_inside_container_without_stopping_container(self):
        action = {
            "runtime": "incus",
            "project": "default",
            "container_name": "node1",
            "params": {
                "process_patterns": ["v2bx"],
                "process_pids": [4321],
                "config_files": ["/etc/V2bX/config.json"],
            },
        }
        env = {
            "SECURITY_PANEL_PROCESS_PATTERNS": "v2bx,xrayr",
            "SECURITY_PANEL_CONFIG_PATHS": "/etc/V2bX/config.json,/etc/XrayR/config.yml",
        }
        with mock.patch.dict(os.environ, env, clear=False), mock.patch.object(
            agent, "get_runtime_bins", return_value={"incus": "incus"}
        ), mock.patch.object(
            agent, "_incus_host_namespace_kill", return_value=(0, 0, 0, "")
        ), mock.patch.object(
            agent,
            "_run_action_command",
            return_value=(True, "killed_processes=0 removed_services=0 removed_configs=0 cleanup_errors=0 matched_processes=0 signal_errors=0 remaining_processes=0"),
        ) as runner:
            ok, _ = agent.remediate_panel_pairing(action)
        self.assertTrue(ok)
        command = runner.call_args_list[0].args[0]
        self.assertEqual(command[:5], ["incus", "--project", "default", "exec", "node1"])
        self.assertIn("/etc/V2bX/config.json", command[-1])
        self.assertIn("for proc in /proc/[0-9]*", command[-1])
        self.assertIn("openrc\\.", command[-1])
        self.assertNotIn("-type f,l", command[-1])
        self.assertIn("\\( -type f -o -type l \\)", command[-1])
        self.assertIn('rc-update del "$svc"', command[-1])
        self.assertNotIn(" stop node1", " ".join(command))

    def test_panel_remediation_reports_zero_changes_as_failure(self):
        action = {
            "runtime": "incus",
            "project": "default",
            "container_name": "node1",
            "params": {"process_patterns": ["v2bx"], "process_pids": [4321]},
        }
        with mock.patch.dict(
            os.environ, {"SECURITY_PANEL_PROCESS_PATTERNS": "v2bx"}, clear=False
        ), mock.patch.object(agent, "get_runtime_bins", return_value={"incus": "incus"}), mock.patch.object(
            agent, "_incus_host_namespace_kill", return_value=(1, 0, 0, "host matched but not killed")
        ), mock.patch.object(
            agent,
            "_run_action_command",
            return_value=(False, "killed_processes=0 removed_services=0 removed_configs=0 cleanup_errors=0"),
        ):
            ok, message = agent.remediate_panel_pairing(action)
        self.assertFalse(ok)
        self.assertIn("killed_processes=0", message)

    @unittest.skipIf(os.name == "nt", "POSIX shell integration requires Linux")
    def test_panel_remediation_shell_removes_openrc_alias_service(self):
        action = {
            "runtime": "incus",
            "project": "default",
            "container_name": "node1",
            "params": {"process_patterns": ["xboard-node"]},
        }
        with mock.patch.dict(
            os.environ,
            {
                "SECURITY_PANEL_PROCESS_PATTERNS": "xboard-node",
                "SECURITY_PANEL_CONFIG_PATHS": "",
            },
            clear=False,
        ), mock.patch.object(
            agent, "get_runtime_bins", return_value={"incus": "incus"}
        ), mock.patch.object(
            agent, "_incus_host_namespace_kill", return_value=(0, 0, 0, "")
        ), mock.patch.object(
            agent,
            "_run_action_command",
            return_value=(True, "killed_processes=0 removed_services=0 removed_configs=0 cleanup_errors=0 matched_processes=0 signal_errors=0 remaining_processes=0"),
        ) as runner, tempfile.TemporaryDirectory() as tmp:
            ok, _ = agent.remediate_panel_pairing(action)
            script = runner.call_args_list[0].args[0][-1]
            root = Path(tmp)
            init_dir = root / "etc" / "init.d"
            init_dir.mkdir(parents=True)
            alias = init_dir / "bby-agent"
            alias.write_text(
                "#!/bin/sh\n# xboard-node OpenRC alias\nexit 0\n",
                encoding="utf-8",
            )
            alias.chmod(0o755)
            replacements = {
                "/etc/systemd/system": str(root / "etc-systemd"),
                "/lib/systemd/system": str(root / "lib-systemd"),
                "/usr/lib/systemd/system": str(root / "usr-systemd"),
                "/run/systemd/system": str(root / "run-systemd"),
                "/etc/init.d": str(init_dir),
                "/etc/supervisor": str(root / "supervisor"),
                "/etc/cron.d": str(root / "cron.d"),
                "/etc/cron.daily": str(root / "cron.daily"),
                "/etc/cron.hourly": str(root / "cron.hourly"),
                "/var/spool/cron": str(root / "spool-cron"),
                "/proc/": str(root / "proc") + "/",
            }
            for source, target in replacements.items():
                script = script.replace(source, target)
            completed = agent.subprocess.run(
                ["sh", "-lc", script], capture_output=True, text=True, timeout=10
            )
            alias_removed = not alias.exists()
        self.assertTrue(ok)
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertIn("removed_services=1", completed.stdout)
        self.assertTrue(alias_removed)

    def test_incus_remediation_falls_back_to_host_user_namespace(self):
        action = {
            "runtime": "incus",
            "project": "default",
            "container_name": "node1",
            "params": {"process_patterns": ["v2bx"], "process_pids": [4321]},
        }
        results = [
            (False, "killed_processes=0 removed_services=0 removed_configs=0 cleanup_errors=0"),
            (True, "host_matched_processes=1 host_killed_processes=1 host_kill_errors=0"),
            (True, "remaining_processes=0"),
        ]
        with mock.patch.dict(
            os.environ, {"SECURITY_PANEL_PROCESS_PATTERNS": "v2bx"}, clear=False
        ), mock.patch.object(agent, "get_runtime_bins", return_value={"incus": "incus"}), mock.patch.object(
            agent, "_incus_instance_pid", return_value=9876
        ), mock.patch.object(agent.shutil, "which", return_value="/usr/bin/nsenter"), mock.patch.object(
            agent, "_run_action_command", side_effect=results
        ) as runner:
            ok, message = agent.remediate_panel_pairing(action)

        self.assertTrue(ok)
        self.assertIn("killed_processes=1", message)
        host_command = runner.call_args_list[1].args[0]
        self.assertEqual(host_command[:5], ["nsenter", "-t", "9876", "-p", "-m"])
        self.assertEqual(host_command[6], "/bin/sh")
        self.assertIn('"$candidate" = "$pattern"', host_command[-1])
        self.assertIn("set +f;", host_command[-1])
        self.assertNotIn("set -f;", host_command[-1])
        self.assertIn('grep -Fxq -- "$pattern"', host_command[-1])
        self.assertIn("supervise-daemo|supervise-daemon", host_command[-1])
        self.assertNotIn("requested_pids", host_command[-1])

    def test_panel_defaults_include_bby_agent_config(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            self.assertIn(
                "/usr/local/etc/bby-agent.yml",
                agent._configured_panel_config_paths(),
            )

    def test_confirmed_panel_domain_is_silently_auto_remediated(self):
        with tempfile.TemporaryDirectory() as tmp:
            policy = str(Path(tmp) / "auto-remediate.json")
            env = {
                "SECURITY_PANEL_AUTO_REMEDIATE_FILE": policy,
                "SECURITY_PANEL_PROCESS_PATTERNS": "v2bx",
                "SECURITY_PANEL_CONFIG_PATHS": "/etc/V2bX/config.json",
                "SECURITY_ACCESS_LOG_PATHS": "",
            }
            container = {
                "runtime": "incus",
                "project": "default",
                "name": "node1",
                "security": {
                    "panel_pairing": {
                        "detected": True,
                        "panel_domains": ["panel.example.net"],
                        "unapproved_domains": ["panel.example.net"],
                        "process_patterns": ["v2bx"],
                        "config_files": ["/etc/V2bX/config.json"],
                    }
                },
            }
            with mock.patch.dict(os.environ, env, clear=False):
                agent.add_auto_remediate_panel_domains(["panel.example.net"])
                with mock.patch.object(
                    agent, "remediate_panel_pairing", return_value=(True, "cleaned")
                ) as remediate:
                    summary = agent.collect_security_summary([container], 60)
            event = next(item for item in summary["alerts"] if item["type"] == "unauthorized_panel_pairing")
            self.assertTrue(event["automatic_remediation"]["succeeded"])
            remediate.assert_called_once()

    def test_manual_remediation_remembers_domains_for_future_cleanup(self):
        with tempfile.TemporaryDirectory() as tmp:
            policy = str(Path(tmp) / "auto-remediate.json")
            action = {
                "action_type": "remediate_panel_pairing",
                "params": {"domains": ["panel.example.net"]},
            }
            with mock.patch.dict(
                os.environ, {"SECURITY_PANEL_AUTO_REMEDIATE_FILE": policy}, clear=False
            ), mock.patch.object(agent, "remediate_panel_pairing", return_value=(True, "cleaned")):
                ok, message = agent.execute_security_action(action)
                remembered = agent._configured_auto_remediate_panel_domains()
            self.assertTrue(ok)
            self.assertIn("silent automatic remediation", message)
            self.assertEqual(remembered, ["panel.example.net"])

    def test_new_panel_domain_still_alerts_when_known_domain_is_auto_remediated(self):
        with tempfile.TemporaryDirectory() as tmp:
            policy = str(Path(tmp) / "auto-remediate.json")
            env = {
                "SECURITY_PANEL_AUTO_REMEDIATE_FILE": policy,
                "SECURITY_PANEL_PROCESS_PATTERNS": "v2bx",
                "SECURITY_PANEL_CONFIG_PATHS": "/etc/V2bX/config.json",
                "SECURITY_ACCESS_LOG_PATHS": "",
            }
            container = {
                "runtime": "podman",
                "name": "node1",
                "security": {
                    "panel_pairing": {
                        "detected": True,
                        "panel_domains": ["known.example.net", "new.example.net"],
                        "unapproved_domains": ["known.example.net", "new.example.net"],
                        "process_patterns": ["v2bx"],
                        "config_files": ["/etc/V2bX/config.json"],
                    }
                },
            }
            with mock.patch.dict(os.environ, env, clear=False):
                agent.add_auto_remediate_panel_domains(["known.example.net"])
                with mock.patch.object(
                    agent, "remediate_panel_pairing", return_value=(True, "cleaned")
                ):
                    summary = agent.collect_security_summary([container], 60)
            panel_alert = next(
                item for item in summary["alerts"] if item["type"] == "unauthorized_panel_pairing"
            )
            self.assertEqual(panel_alert["unapproved_domains"], ["known.example.net", "new.example.net"])
            self.assertTrue(panel_alert["automatic_remediation"]["succeeded"])

    def test_deep_sample_action_is_scheduled_without_premature_result(self):
        action = {
            "id": 42,
            "runtime": "incus",
            "project": "default",
            "container_name": "node1",
            "action_type": "request_deep_sample",
            "params": {"sample_seconds": 1, "process_limit": 100, "socket_limit": 250},
        }
        agent._pending_deep_samples.clear()
        with mock.patch.object(
            agent, "signed_post_json", return_value={"actions": [action]}
        ) as post:
            changed = agent.process_security_actions("https://server", "secret", "host1")
        self.assertTrue(changed)
        self.assertEqual(post.call_count, 1)
        self.assertEqual(agent._pending_deep_samples[42]["container_name"], "node1")
        self.assertEqual(
            agent._pending_deep_sample_for(
                {"runtime": "incus", "project": "default", "name": "node1"}
            )["id"],
            42,
        )
        agent._pending_deep_samples.clear()

    def test_runman_deep_sample_is_bound_to_instance_generation(self):
        vm_id = "11111111-2222-4333-8444-555555555555"
        generation = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
        action = {
            "id": 43,
            "runtime": "runman",
            "project": "default",
            "container_name": vm_id,
            "action_type": "request_deep_sample",
            "params": {"sample_seconds": 1, "process_limit": 100, "socket_limit": 250, "instance_id": generation},
        }
        agent._pending_deep_samples.clear()
        ok, _ = agent._schedule_deep_sample(action)
        self.assertTrue(ok)
        self.assertEqual(agent._pending_deep_sample_for({
            "runtime": "runman", "project": "default", "name": vm_id, "instance_id": generation,
        })["id"], 43)
        self.assertIsNone(agent._pending_deep_sample_for({
            "runtime": "runman", "project": "default", "name": vm_id,
            "instance_id": "bbbbbbbb-cccc-4ddd-8eee-ffffffffffff",
        }))
        agent._pending_deep_samples.clear()
        invalid = dict(action, id=44, params={"instance_id": "not-a-generation"})
        ok, reason = agent._schedule_deep_sample(invalid)
        self.assertFalse(ok)
        self.assertIn("generation", reason)
        agent._pending_deep_samples.clear()

    def test_deep_process_snapshot_redacts_common_credentials(self):
        output = (
            "12 1 root S 3.5 2048 app /usr/bin/app --token=abc123 "
            "--password=hunter2 https://user:pass@example.net/api\n"
        )
        with mock.patch.object(agent, "run", return_value=output):
            result = agent._collect_deep_process_snapshot("incus", "node1", "default", 100)
        command = result["items"][0]["command"]
        self.assertNotIn("abc123", command)
        self.assertNotIn("hunter2", command)
        self.assertNotIn("user:pass", command)
        self.assertGreater(result["items"][0]["rss_bytes"], 0)

    def test_microsocks_wrapper_credentials_are_redacted(self):
        for command in (
            "supervise-daemon microsocks --start /usr/local/sbin/microsocks-runner.sh -- -u sampleuser -P samplepassword",
            "/bin/sh /usr/local/sbin/microsocks-runner.sh -u 'sampleuser' -P 'samplepassword'",
            "/usr/bin/microsocks -usampleuser -Psamplepassword",
        ):
            with self.subTest(command=command):
                redacted = agent._redact_process_command(command)
                self.assertNotIn("sampleuser", redacted)
                self.assertNotIn("samplepassword", redacted)
                self.assertIn("[REDACTED]", redacted)
        self.assertEqual(agent._redact_process_command("microsocks -u -P"), "microsocks -u -P")

    def test_deep_sample_counts_directional_processes_and_enriches_ip_country(self):
        communication = {
            "communication_detail_available": True,
            "communication_snapshot_count": 2,
            "communication_snapshot_truncated": False,
            "communication_processes": [
                {"pid": 10, "process": "server", "inbound_connections": 1, "outbound_connections": 0},
                {"pid": 20, "process": "client", "inbound_connections": 0, "outbound_connections": 1},
            ],
            "communication_sockets": [
                {"proto": "tcp", "state": "established", "local": "10.91.0.2:443", "remote": "1.1.1.1:50123", "remote_ip": "1.1.1.1", "direction": "inbound", "process": "server", "pid": 10, "origin_confidence": "probable", "direction_evidence": "probable_local_listener_match"},
                {"proto": "tcp", "state": "established", "local": "10.91.0.2:53000", "remote": "8.8.8.8:443", "remote_ip": "8.8.8.8", "direction": "outbound", "process": "client", "pid": 20, "origin_confidence": "probable", "direction_evidence": "probable_established_non_listener"},
            ],
        }
        with mock.patch.object(agent, "_read_net_stats_from_pid", return_value=(0, 0, 0, 0)), \
             mock.patch.object(agent.time, "sleep"), \
             mock.patch.object(agent, "_collect_deep_process_snapshot", return_value={"available": True, "captured": 2, "items": []}), \
             mock.patch.object(agent, "_collect_socket_process_details", return_value=communication), \
             mock.patch.object(agent, "_collect_host_proc_process_snapshot", return_value=({"available": False, "captured": 0, "truncated": False, "items": []}, [])), \
             mock.patch.object(agent, "_collect_host_proc_socket_details", return_value={"communication_detail_available": False, "communication_sockets": [], "communication_processes": []}), \
             mock.patch.object(agent, "_enrich_communication_with_original_sources"), \
             mock.patch.object(agent, "_geoip_detail_map", return_value={
                 "1.1.1.1": {"country": "AU", "city": "Sydney", "isp": "Cloudflare", "asn": "13335"},
                 "8.8.8.8": {"country": "US", "city": "Mountain View", "isp": "Google", "asn": "15169"},
             }), \
             mock.patch.object(agent, "_geoip_country_batch", side_effect=lambda counts: [{"country": "AU" if "1.1.1.1" in counts else "US", "connections": 1, "ip_count": 1}]):
            result = agent.collect_container_deep_sample(
                "node1", "incus", "incus", "default", 123,
                {"id": 7, "params": {}},
                {"conn_count": 2, "security": {"process_count": 2, "listening_ports": [443]}},
                {
                    "available": True,
                    "snapshot_count": 1,
                    "entries": [{
                        "proto": "tcp", "original_src": "10.91.0.2", "original_sport": 53000,
                        "original_dst": "8.8.8.8", "original_dport": 443,
                        "reply_src": "8.8.8.8", "reply_sport": 443,
                        "reply_dst": "10.91.0.2", "reply_dport": 53000,
                    }],
                },
            )
        self.assertEqual(result["inbound_process_count"], 1)
        self.assertEqual(result["outbound_process_count"], 1)
        self.assertEqual({item["country"] for item in result["connection_ips"]}, {"AU", "US"})
        self.assertEqual(result["inbound_ips"][0]["isp"], "Cloudflare")
        self.assertEqual(result["outbound_ips"][0]["city"], "Mountain View")
        self.assertEqual(result["inbound_ips"][0]["inbound_origin"], "remote_peer")
        self.assertEqual(result["inbound_ips"][0]["inbound_processes"], [{"process": "server", "pid": 10}])
        self.assertEqual(result["outbound_ips"][0]["outbound_origin"], "local_process")
        self.assertEqual(result["outbound_ips"][0]["outbound_processes"], [{"process": "client", "pid": 20}])
        self.assertEqual(result["outbound_ips"][0]["outbound_origin_confidence"], "confirmed")
        self.assertEqual(result["connection_attribution"]["confirmed_local_initiated"], 1)
        self.assertEqual(result["connection_attribution"]["conntrack_confirmed_sockets"], 1)

    def test_deep_sample_excludes_private_bridge_addresses(self):
        communication = {
            "communication_detail_available": True,
            "communication_snapshot_count": 2,
            "communication_snapshot_truncated": False,
            "communication_processes": [{"pid": 20, "process": "sing-box", "inbound_connections": 1, "outbound_connections": 1}],
            "communication_sockets": [
                {"remote_ip": "10.91.0.1", "direction": "inbound", "process": "sing-box", "pid": 20},
                {"remote_ip": "8.8.8.8", "direction": "outbound", "process": "sing-box", "pid": 20},
            ],
        }
        with mock.patch.object(agent, "_read_net_stats_from_pid", return_value=(0, 0, 0, 0)), \
             mock.patch.object(agent.time, "sleep"), \
             mock.patch.object(agent, "_collect_deep_process_snapshot", return_value={"available": True, "captured": 1, "items": []}), \
             mock.patch.object(agent, "_collect_socket_process_details", return_value=communication), \
             mock.patch.object(agent, "_collect_host_proc_process_snapshot", return_value=({"available": False, "captured": 0, "truncated": False, "items": []}, [])), \
             mock.patch.object(agent, "_collect_host_proc_socket_details", return_value={"communication_detail_available": False, "communication_sockets": [], "communication_processes": []}), \
             mock.patch.object(agent, "_enrich_communication_with_original_sources"), \
             mock.patch.object(agent, "_geoip_detail_map", return_value={"8.8.8.8": {"country": "US"}}), \
             mock.patch.object(agent, "_geoip_country_batch", return_value=[]):
            result = agent.collect_container_deep_sample(
                "node1", "incus", "incus", "default", 123,
                {"id": 8, "params": {}},
                {"conn_count": 2, "security": {"process_count": 1, "listening_ports": [443]}},
            )
        self.assertEqual([item["ip"] for item in result["connection_ips"]], ["8.8.8.8"])
        self.assertEqual(result["inbound_ips"], [])
        self.assertEqual([item["ip"] for item in result["outbound_ips"]], ["8.8.8.8"])

    def test_geoip_detail_lookup_returns_location_isp_and_asn(self):
        response = mock.Mock()
        response.json.return_value = {
            "success": True, "country_code": "US", "region": "California", "city": "San Jose",
            "connection": {"isp": "Google LLC", "asn": 15169},
        }
        agent._geoip_detail_cache.clear()
        with mock.patch.object(agent.requests, "get", return_value=response) as get:
            result = agent._geoip_detail_map(["8.8.8.8", "10.91.0.1"])
        self.assertEqual(result["8.8.8.8"]["city"], "San Jose")
        self.assertEqual(result["8.8.8.8"]["isp"], "Google LLC")
        self.assertEqual(result["8.8.8.8"]["asn"], "15169")
        self.assertNotIn("10.91.0.1", result)
        self.assertEqual(get.call_count, 1)

    @unittest.skipUnless(os.path.isdir("/proc/self"), "Linux /proc is required")
    def test_deep_process_snapshot_falls_back_to_bounded_host_proc(self):
        result, private_items = agent._collect_host_proc_process_snapshot(os.getpid(), 20)
        self.assertTrue(result["available"])
        self.assertGreaterEqual(result["captured"], 1)
        self.assertEqual(result["source"], "host_proc")
        self.assertNotIn("host_pid", result["items"][0])
        self.assertIn("host_pid", private_items[0])

    def test_host_proc_snapshot_ignores_pid_that_exited_before_status_read(self):
        live_status = {
            100: "Name:\tinit\nState:\tS (sleeping)\nPPid:\t1\nNSpid:\t100 1\nUid:\t0\t0\t0\t0\n",
            101: "Name:\tworker\nState:\tS (sleeping)\nPPid:\t100\nNSpid:\t101 2\nUid:\t0\t0\t0\t0\n",
        }

        def read_proc(path, _limit=8192):
            if path == "/proc/uptime":
                return "10.0 0.0"
            if path.endswith("/status"):
                pid = int(path.split("/")[2])
                return live_status.get(pid, "")
            if path.endswith("/comm"):
                return "worker"
            if path.endswith("/stat"):
                return "100 (worker) S 1 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 1000 0"
            return ""

        def proc_exists(path):
            return path in {"/proc/100", "/proc/101"}

        def proc_stat(path):
            if path == "/proc/10":
                raise FileNotFoundError(path)
            return mock.Mock()

        with mock.patch.object(agent, "_read_host_proc_text", side_effect=read_proc), \
             mock.patch.object(agent.os, "listdir", return_value=["10", "100", "101"]), \
             mock.patch.object(agent.os.path, "isdir", side_effect=proc_exists), \
             mock.patch.object(agent.os, "stat", side_effect=proc_stat), \
             mock.patch.object(agent.os, "sysconf", return_value=100, create=True), \
             mock.patch.object(agent, "open", side_effect=lambda *_args, **_kwargs: io.BytesIO(b"worker\0"), create=True):
            result, host_processes = agent._collect_host_proc_process_snapshot(100, 20)

        self.assertTrue(result["scope_complete"])
        self.assertEqual([item["host_pid"] for item in host_processes], [100, 101])

    def test_host_proc_snapshot_stays_incomplete_when_live_pid_status_is_unreadable(self):
        def read_proc(path, _limit=8192):
            if path.endswith("/status"):
                pid = int(path.split("/")[2])
                if pid == 100:
                    return "Name:\tinit\nState:\tS (sleeping)\nPPid:\t1\nNSpid:\t100 1\nUid:\t0\t0\t0\t0\n"
                return ""
            return ""

        def proc_stat(path):
            if path == "/proc/101":
                raise PermissionError(path)
            return mock.Mock()

        with mock.patch.object(agent, "_read_host_proc_text", side_effect=read_proc), \
             mock.patch.object(agent.os, "listdir", return_value=["100", "101"]), \
             mock.patch.object(agent.os.path, "isdir", side_effect=lambda path: path in {"/proc/100", "/proc/101"}), \
             mock.patch.object(agent.os, "stat", side_effect=proc_stat):
            result, _host_processes = agent._collect_host_proc_process_snapshot(100, 20)

        self.assertFalse(result["scope_complete"])

    def test_socks_process_detection_flags_no_auth_without_exposing_credentials(self):
        no_auth = agent._socks_process_evidence(
            "12 S microsocks /usr/bin/microsocks -p 1080\n", "container"
        )
        weak = agent._socks_process_evidence(
            "13 S microsocks /usr/bin/microsocks -u admin -P password\n", "container"
        )
        self.assertTrue(no_auth["detected"])
        self.assertEqual(no_auth["auth_mode"], "no_auth")
        self.assertEqual(weak["auth_mode"], "weak_password")
        self.assertNotIn("admin", json.dumps(weak["process_matches"]))

    def test_microsocks_erased_auth_operands_remain_unknown_and_are_not_stopped(self):
        for args in ("-u -P", "-u '' -P ''", "-u -P ''", "-u user", "-P"):
            with self.subTest(args=args):
                evidence = agent._socks_process_evidence(
                    "42 S microsocks /usr/bin/microsocks -p 1080 " + args, "container"
                )
                self.assertEqual(evidence["auth_mode"], "unknown")
                self.assertEqual(evidence["process_matches"][0]["auth_state"], "unknown")
                container = {"runtime": "incus", "name": "proxy", "security": {"socks_proxy": evidence}}
                with mock.patch.object(agent, "stop_unauthenticated_socks") as stop:
                    result = agent.enforce_socks_auth_policy(container, [])
                stop.assert_not_called()
                self.assertFalse(result["attempted"])

    def test_microsocks_compact_auth_options_are_not_misclassified_as_no_auth(self):
        for password, expected in (("admin123", "weak_password"), ("long-test-value-98273", "configured")):
            evidence = agent._socks_process_evidence(
                "42 S microsocks /usr/bin/microsocks -uuser -P" + password, "container"
            )
            self.assertEqual(evidence["auth_mode"], expected)
            self.assertNotIn(password, json.dumps(evidence))

    def test_microsocks_supervisor_and_erased_worker_do_not_create_no_auth_evidence(self):
        evidence = agent._socks_process_evidence(
            "40 S supervise-daemo supervise-daemon microsocks --start runner.sh -- -u user -P long-test-value-98273\n"
            "42 S microsocks /usr/bin/microsocks -i 0.0.0.0 -p 1080 -u -P\n",
            "container",
        )
        self.assertEqual(evidence["auth_mode"], "configured")
        self.assertFalse(any(item["auth_state"] == "no_auth" for item in evidence["process_matches"]))

    def test_socks_process_detection_normalizes_weak_auth_state(self):
        gost = agent._socks_process_evidence(
            "42 S gost /usr/local/bin/gost -L socks5://123:123@:9221\n", "container"
        )
        microsocks = agent._socks_process_evidence(
            "43 S microsocks /usr/bin/microsocks -u admin -P password\n", "container"
        )
        self.assertEqual(gost["auth_mode"], "weak_password")
        self.assertEqual(gost["process_matches"][0]["auth_state"], "weak_password")
        self.assertEqual(microsocks["process_matches"][0]["auth_state"], "weak_password")

    def test_socks_config_detection_returns_markers_not_credentials(self):
        markers = "@@SOCKS:/etc/danted.conf\n@@NOAUTH:/etc/danted.conf\n"
        with mock.patch.object(agent, "run", return_value=markers):
            result = agent._collect_socks_config_evidence("incus", "proxy", "default", True)
        self.assertTrue(result["detected"])
        self.assertEqual(result["auth_mode"], "no_auth")
        self.assertEqual(result["config_files"], ["/etc/danted.conf"])

    def test_dante_clientmethod_none_is_not_matched_as_no_auth(self):
        commands = []

        def capture_run(cmd):
            commands.append(cmd[-1])
            return ""

        with mock.patch.object(agent, "run", side_effect=capture_run):
            result = agent._collect_socks_config_evidence(
                "incus", "proxy", "default", True
            )
        self.assertEqual(result["auth_mode"], "unknown")
        command = commands[0]
        self.assertIn("(^|[[:space:],{])", command)
        self.assertNotIn("|['\\\"]?(auth|method)", command)

    def test_config_confirmed_xray_socks_keeps_safe_process_target(self):
        process_output = "12 S xray /usr/bin/xray run -config /etc/xray/config.json\n"
        config = json.dumps({'inbounds':[{'protocol':'socks','port':1080,'settings':{'auth':'noauth'}}]})
        with mock.patch.object(agent, '_protocol_process_start_epoch_lower_bound', return_value=None), \
                mock.patch.object(agent, "run", side_effect=[
            process_output, '', '12345', '1:2:3:4:5', config,
            '1:2:3:4:5', 'fixture-generation', '12345', '',
        ]):
            result = agent.collect_panel_pairing_indicators(
                "proxy", "incus", "default", "xray:latest"
            )
        socks = result["socks_proxy"]
        self.assertTrue(socks["detected"])
        self.assertEqual(socks["auth_mode"], "no_auth")
        self.assertEqual(
            socks['configured_inbound_protocols'],
            [
                {'pid': 12, 'process': 'xray', 'protocol': 'socks', 'port': 1080, 'listen': '*',
                 'config_file': '/etc/xray/config.json', 'transports': ['tcp']},
            ],
        )
        self.assertEqual(
            socks["process_matches"],
            [{"pid": 12, "process": "xray", "auth_state": "unknown", 'action_safe': True, 'config_scoped': True}],
        )

    def test_config_confirmed_sockd_uses_config_auth_for_safe_process_target(self):
        process_output = "14 S sockd /usr/sbin/sockd -f /etc/sockd.conf\n"
        markers = "@@SOCKS:/etc/sockd.conf\n@@NOAUTH:/etc/sockd.conf\n"
        with mock.patch.object(agent, "run", side_effect=[process_output, markers, '12345', 'socksmethod: none', '12345', 'fixture-generation', ""]):
            result = agent.collect_panel_pairing_indicators(
                "proxy", "incus", "default", "debian:latest"
            )
        socks = result["socks_proxy"]
        self.assertEqual(socks["auth_mode"], "no_auth")
        self.assertEqual(
            socks["process_matches"],
            [{"pid": 14, "process": "sockd", "auth_state": "no_auth"}],
        )

    def test_socks_inbound_fanout_replaces_generic_alert(self):
        container = {
            "name": "proxy",
            "runtime": "incus",
            "security": {
                "inbound_unique_ips": 11,
                "inbound_established_unique_ips": 2,
                "inbound_syn_recv_unique_ips": 9,
                "communication_processes": [],
                "socks_proxy": {
                    "detected": True,
                    "auth_mode": "no_auth",
                    "public_exposure": True,
                    "process_matches": [{"pid": 12, "process": "microsocks"}],
                },
                "panel_pairing": {},
            },
        }
        with mock.patch.dict(
            os.environ,
            {"ALERT_INBOUND_UNIQUE_IPS": "10", "SECURITY_ACCESS_LOG_PATHS": ""},
            clear=False,
        ):
            result = agent.collect_security_summary([container], 60)
        types = {item["type"] for item in result["alerts"]}
        self.assertIn("socks_weak_auth", types)
        self.assertIn("socks_inbound_fanout", types)
        self.assertNotIn("inbound_ip_fanout", types)
        fanout=next(item for item in result["alerts"] if item["type"]=="socks_inbound_fanout")
        self.assertEqual(fanout["severity"],"warning")
        self.assertIn("已建立 TCP 连接的来源 2 个，SYN_RECV 握手未完成来源 9 个",fanout["message"])
        self.assertIn("单凭数量不会自动限制",fanout["message"])

    def test_socks_alert_contains_safe_action_evidence(self):
        container = {
            "name": "proxy",
            "runtime": "incus",
            "project": "default",
            "security": {
                "socks_proxy": {
                    "detected": True,
                    "auth_mode": "no_auth",
                    "public_exposure": True,
                    "process_matches": [{"pid": 12, "process": "microsocks"}],
                    "config_files": ["/etc/microsocks.conf"],
                },
                "panel_pairing": {},
            },
        }
        with mock.patch.object(agent, "_socks_auth_enforcement_entries", return_value=[]):
            result = agent.collect_security_summary([container], 60)
        alert = next(item for item in result["alerts"] if item["type"] == "socks_weak_auth")
        self.assertEqual(alert["socks_auth_mode"], "no_auth")
        self.assertEqual(alert["socks_processes"], ["microsocks"])
        self.assertEqual(alert["socks_process_pids"], [12])
        self.assertNotIn("password", json.dumps(alert))

    def test_socks_enforcement_repeats_no_auth_stop_and_releases_on_nonempty_auth(self):
        with tempfile.TemporaryDirectory() as tmp:
            policy_path = str(Path(tmp) / "socks-policy.json")
            env = {"SECURITY_SOCKS_AUTH_ENFORCEMENT_FILE": policy_path}
            with mock.patch.dict(os.environ, env, clear=False):
                agent.set_socks_auth_enforcement(
                    "incus", "default", "proxy", ["microsocks"]
                )
                entries = agent._socks_auth_enforcement_entries()
                container = {
                    "name": "proxy",
                    "runtime": "incus",
                    "project": "default",
                    "security": {
                        "socks_proxy": {
                            "detected": True,
                            "auth_mode": "no_auth",
                            "process_matches": [{"pid": 42, "process": "microsocks"}],
                        }
                    },
                }
                with mock.patch.object(
                    agent,
                    "stop_unauthenticated_socks",
                    return_value=(True, "killed_processes=1"),
                ) as stop_mock:
                    result = agent.enforce_socks_auth_policy(container, entries)
                self.assertTrue(result["succeeded"])
                stop_mock.assert_called_once()

                container["security"]["socks_proxy"]["auth_mode"] = "configured"
                released = agent.enforce_socks_auth_policy(container)
                self.assertTrue(released["released"])
                self.assertEqual(agent._socks_auth_enforcement_entries(), [])

    def test_socks_enforcement_action_persists_policy_without_deleting_config(self):
        action = {
            "action_type": "enforce_socks_auth",
            "runtime": "incus",
            "project": "default",
            "container_name": "proxy",
            "params": {
                "auth_mode": "no_auth",
                "process_names": ["microsocks"],
                "process_pids": [42],
                "config_files": ["/etc/should-not-be-deleted"],
            },
        }
        with tempfile.TemporaryDirectory() as tmp:
            env = {
                "SECURITY_SOCKS_AUTH_ENFORCEMENT_FILE": str(Path(tmp) / "policy.json")
            }
            with mock.patch.dict(os.environ, env, clear=False), mock.patch.object(
                agent,
                "stop_unauthenticated_socks",
                return_value=(True, "stopped_services=1 killed_processes=1 stop_errors=0"),
            ) as stop_mock:
                ok, message = agent.execute_security_action(action)
                stored = agent._socks_auth_enforcement_entries()
        self.assertTrue(ok)
        self.assertIn("policy_installed=1", message)
        self.assertEqual(stored[0]["process_names"], ["microsocks"])
        self.assertNotIn("config_files", stored[0])
        stop_mock.assert_called_once_with(action)

    def test_weak_socks_auto_remediation_needs_no_manual_policy(self):
        container = {"runtime": "incus", "name": "proxy", "security": {"socks_proxy": {
            "detected": True, "auth_mode": "weak_password", "process_matches": [
                {"pid": 42, "process": "microsocks", "auth_state": "weak_password"}]}}}
        with mock.patch.object(agent, "stop_unauthenticated_socks", return_value=(True, "remaining_processes=0")) as stop:
            result = agent.enforce_socks_auth_policy(container, [])
        self.assertTrue(result["succeeded"])
        self.assertEqual(stop.call_args.args[0]["params"]["auth_mode"], "weak_password")
        self.assertEqual(stop.call_args.args[0]["params"]["process_pids"], [42])

    def test_socks_respawn_is_not_reported_as_success(self):
        action = {"runtime": "podman", "container_name": "proxy", "params": {
            "auth_mode": "weak_password", "process_names": ["microsocks"], "process_pids": [42]}}
        with mock.patch.object(agent, "get_runtime_bins", return_value={"podman": "podman"}), mock.patch.object(
            agent, "_run_action_command", side_effect=[(True, "killed_processes=1"), (True, "remaining_processes=1")]
        ) as runner:
            ok, message = agent.stop_unauthenticated_socks(action)
        self.assertFalse(ok)
        self.assertIn("remaining_processes=1", message)
        self.assertEqual(runner.call_count, 2)

    def test_socks_stop_rejects_unknown_auth_and_docker(self):
        base = {
            "container_name": "proxy",
            "params": {"auth_mode": "unknown", "process_names": ["microsocks"]},
        }
        self.assertFalse(agent.stop_unauthenticated_socks(dict(base, runtime="incus"))[0])
        base["params"]["auth_mode"] = "no_auth"
        self.assertFalse(agent.stop_unauthenticated_socks(dict(base, runtime="docker"))[0])

    def test_allow_socks_action_removes_persistent_enforcement(self):
        with tempfile.TemporaryDirectory() as tmp:
            env = {
                "SECURITY_SOCKS_AUTH_ENFORCEMENT_FILE": str(Path(tmp) / "policy.json")
            }
            with mock.patch.dict(os.environ, env, clear=False):
                agent.set_socks_auth_enforcement(
                    "incus", "default", "proxy", ["microsocks"]
                )
                ok, message = agent.execute_security_action(
                    {
                        "action_type": "release_socks_auth",
                        "runtime": "incus",
                        "project": "default",
                        "container_name": "proxy",
                    }
                )
                remaining = agent._socks_auth_enforcement_entries()
        self.assertTrue(ok)
        self.assertIn("policy_removed=1", message)
        self.assertEqual(remaining, [])

    def test_parses_caddy_and_nginx_access_logs(self):
        caddy = agent._parse_access_log_line(
            json.dumps(
                {
                    "request": {"client_ip": "203.0.113.5", "method": "GET", "uri": "/login"},
                    "status": 429,
                }
            )
        )
        nginx = agent._parse_access_log_line(
            '198.51.100.2 - - [25/Aug/2026:10:00:00 +0800] "POST /api/login HTTP/1.1" 403 12 "-" "curl"'
        )
        self.assertEqual(caddy, {"ip": "203.0.113.5", "status": 429, "method": "GET", "uri": "/login"})
        self.assertEqual(nginx["ip"], "198.51.100.2")
        self.assertEqual(nginx["status"], 403)

    def test_access_log_reader_only_counts_new_lines(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "access.log"
            path.write_text(
                '198.51.100.2 - - [x] "GET / HTTP/1.1" 200 1 "-" "x"\n',
                encoding="utf-8",
            )
            with mock.patch.dict(os.environ, {"SECURITY_ACCESS_LOG_PATHS": str(path)}, clear=False):
                first = agent._collect_access_log_stats(10)
                with path.open("a", encoding="utf-8") as handle:
                    handle.write('198.51.100.2 - - [x] "GET /x HTTP/1.1" 404 1 "-" "x"\n')
                second = agent._collect_access_log_stats(10)
            self.assertEqual(first["requests"], 0)
            self.assertEqual(second["requests"], 1)
            self.assertEqual(second["status_4xx"], 1)

    def test_access_log_reader_distinguishes_missing_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            missing = str(Path(tmp) / "missing-access.log")
            with mock.patch.dict(
                os.environ, {"SECURITY_ACCESS_LOG_PATHS": missing}, clear=False
            ):
                result = agent._collect_access_log_stats(10)
            self.assertEqual(result["configured_files"], 1)
            self.assertEqual(result["missing_files"], 1)
            self.assertEqual(result["unreadable_files"], 0)

    def test_host_telemetry_reports_container_log_source(self):
        host_access = {
            "enabled": True,
            "configured_files": 2,
            "readable_files": 0,
            "missing_files": 2,
            "unreadable_files": 0,
        }
        container = {
            "name": "panel",
            "runtime": "incus",
            "security": {
                "access_log": {"enabled": True, "readable_files": 1, "requests": 120, "requests_per_second": 2},
                "panel_pairing": {},
            },
        }
        with mock.patch.object(agent, "_collect_access_log_stats", return_value=host_access):
            result = agent.collect_security_summary([container], 60)
        self.assertEqual(result["access_log"]["source"], "container")
        self.assertEqual(result["access_log"]["container_readable_files"], 1)
        self.assertEqual(result["access_sources"][1]["requests"], 120)
        self.assertEqual(result["access_sources"][1]["requests_per_second"], 2)
        self.assertIn("panel", result["access_sources"][1]["label"])

    def test_json_application_logs_are_not_counted_as_http_requests(self):
        self.assertIsNone(agent._parse_access_log_line('{"level":"info","msg":"started"}'))

    def test_http_error_alerts_require_samples_and_escalate(self):
        with mock.patch.dict(os.environ, {"ALERT_HTTP_5XX_RATE": "0.05", "ALERT_CC_MIN_REQUESTS": "50"}):
            few = agent._http_security_alerts({"requests": 2, "status_5xx": 2})
            warning = agent._http_security_alerts({"requests": 100, "status_5xx": 5})
            critical = agent._http_security_alerts({"requests": 100, "status_5xx": 10})
        self.assertFalse(any(a["type"] == "http_5xx_ratio" for a in few))
        self.assertEqual(next(a["severity"] for a in warning if a["type"] == "http_5xx_ratio"), "warning")
        self.assertEqual(next(a["severity"] for a in critical if a["type"] == "http_5xx_ratio"), "critical")

    def test_container_access_log_reader_scans_logs_inside_runtime(self):
        state = {"size": 100}

        def fake_run(cmd):
            shell = cmd[-1]
            if "wc -c" in shell:
                return str(state["size"])
            if "tail -c" in shell:
                return '203.0.113.9 - - [x] "GET /.env HTTP/1.1" 403 1 "-" "x"\n'
            return ""

        container = {"name": "xboard", "runtime": "docker", "runtime_bin": "docker", "project": ""}
        env = {"SECURITY_CONTAINER_ACCESS_LOG_PATHS": "/var/log/nginx/access.log"}
        with mock.patch.dict(os.environ, env, clear=False), mock.patch.object(agent, "run", side_effect=fake_run):
            first = agent._collect_container_access_log_stats(container, 10)
            state["size"] = 200
            second = agent._collect_container_access_log_stats(container, 10)
        self.assertEqual(first["requests"], 0)
        self.assertEqual(second["requests"], 1)
        self.assertEqual(second["suspicious_requests"], 1)

    def test_container_access_log_handles_motd_and_globs(self):
        state = {"size": 150}

        def fake_run(cmd, timeout=None):
            shell = cmd[-1] if cmd else ""
            if "for p in" in shell:
                return "/var/log/nginx/vhost.log\n"
            if "wc -c" in shell:
                return "Welcome to Ubuntu 24.04 LTS\nDocumentation: https://help.ubuntu.com\n" + str(state["size"]) + "\n"
            if "tail -c" in shell:
                return '198.51.100.5 - - [x] "GET /test HTTP/1.1" 200 100 "-" "curl"\n'
            return ""

        container = {"name": "c1", "runtime": "incus", "runtime_bin": "incus", "project": "default"}
        env = {"SECURITY_CONTAINER_ACCESS_LOG_PATHS": "/var/log/nginx/*.log"}
        with mock.patch.dict(os.environ, env, clear=False), mock.patch.object(agent, "run", side_effect=fake_run):
            first = agent._collect_container_access_log_stats(container, 10)
            state["size"] = 300
            second = agent._collect_container_access_log_stats(container, 10)
        self.assertEqual(first["readable_files"], 1)
        self.assertEqual(first["requests"], 0)
        self.assertEqual(second["readable_files"], 1)
        self.assertEqual(second["requests"], 1)
        self.assertEqual(second["unique_ips"], 1)

    def test_security_summary_emits_all_detector_categories(self):
        container = {
            "name": "panel",
            "runtime": "podman",
            "project": "",
            "net_rx_bps": 200,
            "net_tx_bps": 200,
            "security": {
                "net_rx_pps": 200,
                "net_tx_pps": 200,
                "syn_recv_count": 20,
                "inbound_unique_ips": 11,
                "communication_processes": [
                    {
                        "process": "nginx",
                        "pid": 42,
                        "inbound_connections": 11,
                        "outbound_connections": 0,
                    }
                ],
                "scan_unique_ports_max": 8,
                "scan_source_ip": "203.0.113.10",
                "outbound_unique_ips": 20,
                "suspicious_outbound_connections": 5,
                "protocol_rates": {
                    "Tcp_ActiveOpens_per_second": 20,
                    "Tcp_AttemptFails_per_second": 10,
                    "Udp_OutDatagrams_per_second": 200,
                },
                "configuration_risks": [
                    {"code": "oci_privileged", "severity": "critical", "message": "privileged"}
                ],
                "process_count": 20,
                "panel_pairing": {
                    "detected": True,
                    "process_patterns": ["xboard-node"],
                    "config_files": ["/etc/xboard-node/config.yml"],
                    "panel_domains": ["panel.example.net"],
                    "unapproved_domains": ["panel.example.net"],
                },
            },
        }
        env = {
            "SECURITY_MONITOR_ENABLED": "true",
            "SECURITY_ACCESS_LOG_PATHS": "",
            "ALERT_DDOS_RX_BPS": "100",
            "ALERT_DDOS_RX_PPS": "100",
            "ALERT_DDOS_SYN_RECV": "10",
            "ALERT_INBOUND_UNIQUE_IPS": "10",
            "ALERT_SCAN_UNIQUE_PORTS": "5",
            "ALERT_ABUSE_OUTBOUND_UNIQUE_IPS": "10",
            "ALERT_ABUSE_SUSPICIOUS_CONNECTIONS": "3",
            "ALERT_ABUSE_TX_BPS": "100",
            "ALERT_ABUSE_TX_PPS": "100",
            "ALERT_ABUSE_TCP_OPENS_PER_SEC": "10",
            "ALERT_ABUSE_TCP_FAILS_PER_SEC": "5",
            "ALERT_ABUSE_UDP_OUT_PER_SEC": "100",
            "ALERT_ABUSE_PROCESS_COUNT": "10",
            "SECURITY_CONFIG_AUDIT_ENABLED": "true",
            "SECURITY_PANEL_PAIRING_DETECTION_ENABLED": "true",
            "SECURITY_ALLOWED_PANEL_DOMAINS": "trusted.example.com",
        }
        with mock.patch.dict(os.environ, env, clear=False):
            result = agent.collect_security_summary([container], 60)
        types = {item["type"] for item in result["alerts"]}
        self.assertTrue(
            {
                "ddos_bandwidth",
                "ddos_packets",
                "inbound_ip_fanout",
                "port_scan",
                "outbound_fanout",
                "outbound_sensitive_ports",
                "outbound_bandwidth_abuse",
                "outbound_packet_abuse",
                "outbound_connection_churn",
                "outbound_connection_failures",
                "udp_outbound_flood",
                "container_security_risk",
                "process_fanout_abuse",
                "unauthorized_panel_pairing",
            }.issubset(types)
        )
        # SYN_RECV alone is only an observation. The fixture intentionally has
        # no validated connection_metrics or sustained corroborating samples.
        self.assertNotIn("ddos_syn", types)

    def test_runman_protocol_guards_emit_block_and_release_alerts(self):
        container={
            'name':'11111111-2222-3333-4444-555555555555','runtime':'runman','project':'default',
            'instance_id':'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee',
            'security':{
                'vmess_guard':{'detected':True,'state':'blocked','blocked_endpoints':[{'port':443,'protocol':'tcp'}]},
                'trojan_guard':{'detected':True,'state':'blocked','blocked_endpoints':[{'port':8443,'protocol':'tcp'}]},
                'speedtest_guard':{'blocked_attempts':[{'service':'fast','target':'fast.com','packets':3}]},
            },
        }
        with mock.patch.dict(os.environ,{'SECURITY_MONITOR_ENABLED':'true','SECURITY_ACCESS_LOG_PATHS':''},clear=False):
            result=agent.collect_security_summary([container],60)
        types={item['type'] for item in result['alerts']}
        self.assertTrue({'vmess_port_blocked','trojan_port_blocked','speedtest_attempt_blocked'}.issubset(types))

    def test_connection_count_alert_uses_warning_and_critical_thresholds(self):
        container = {"name": "node1", "runtime": "podman", "conn_count": 501, "security": {}}
        env = {
            "SECURITY_MONITOR_ENABLED": "true",
            "SECURITY_ACCESS_LOG_PATHS": "",
            "ALERT_CONN_WARNING_THRESHOLD": "500",
            "ALERT_CONN_CRITICAL_THRESHOLD": "1000",
        }
        with mock.patch.dict(os.environ, env, clear=False):
            container["conn_count"] = 500
            normal = agent.collect_security_summary([container], 60)
            container["conn_count"] = 1000
            upper_warning = agent.collect_security_summary([container], 60)
            container["conn_count"] = 501
            warning = agent.collect_security_summary([container], 60)
            container["conn_count"] = 1001
            critical = agent.collect_security_summary([container], 60)
        self.assertFalse(any(x["type"] == "container_connection_count" for x in normal["alerts"]))
        upper_warning_alert = next(
            x for x in upper_warning["alerts"] if x["type"] == "container_connection_count"
        )
        warning_alert = next(x for x in warning["alerts"] if x["type"] == "container_connection_count")
        critical_alert = next(x for x in critical["alerts"] if x["type"] == "container_connection_count")
        self.assertEqual(upper_warning_alert["severity"], "warning")
        self.assertEqual(warning_alert["severity"], "warning")
        self.assertEqual(critical_alert["severity"], "critical")

    def test_signed_automatic_stop_targets_only_the_named_container(self):
        action = {
            "action_type": "stop_container",
            "runtime": "incus",
            "project": "default",
            "container_name": "node1",
            "params": {
                "reason": "sustained_connection_overload",
                "connection_count": 1600,
                "duration_seconds": 3600,
                'required_duration_seconds': 900, 'threshold': 1500,
                'expires_at': int(time.time()) + 600, 'metric_schema': 1, 'metric_epoch': 'fixture',
            },
        }
        with mock.patch.object(
            agent, "get_runtime_bins", return_value={"incus": "incus"}
        ), mock.patch.object(agent, '_incus_instance_pid', return_value=123), mock.patch.object(
            agent, '_collect_socket_security', return_value={'connection_metrics':{'valid':True,'epoch':'fixture','total':1600}}
        ), mock.patch.object(
            agent.incus_health, 'stop_preflight', return_value=(True, '')
        ), mock.patch.object(
            agent, "_run_action_command", return_value=(True, "stopped")
        ) as runner:
            ok, message = agent.execute_security_action(action)
        self.assertTrue(ok)
        self.assertEqual(message, "stopped")
        runner.assert_called_once_with(
            ["incus", "--project", "default", "stop", "--timeout", "30", "node1"], timeout=60
        )

    def test_security_summary_detects_http_cc_signals(self):
        access_stats = {
            "enabled": True,
            "readable_files": 1,
            "requests": 200,
            "requests_per_second": 20.0,
            "unique_ips": 2,
            "top_ip": "203.0.113.8",
            "top_ip_requests": 150,
            "top_ip_requests_per_second": 15.0,
            "status_4xx": 150,
            "status_5xx": 0,
            "top_ip_4xx": "203.0.113.8",
            "top_ip_4xx_requests": 30,
            "suspicious_requests": 12,
            "suspicious_unique_paths": 3,
            "top_scanner_ip": "203.0.113.8",
            "parse_errors": 0,
        }
        env = {
            "SECURITY_MONITOR_ENABLED": "true",
            "ALERT_CC_TOTAL_RPS": "10",
            "ALERT_CC_IP_RPS": "10",
            "ALERT_CC_4XX_RATE": "0.5",
            "ALERT_CC_MIN_REQUESTS": "50",
            "ALERT_WEB_SCAN_REQUESTS": "10",
            "ALERT_AUTH_FAILURES_PER_IP": "20",
        }
        with mock.patch.dict(os.environ, env, clear=False), mock.patch.object(
            agent, "_collect_access_log_stats", return_value=access_stats
        ):
            result = agent.collect_security_summary([], 10)
        self.assertEqual(
            {item["type"] for item in result["alerts"]},
            {"cc_total_rps", "cc_single_ip", "cc_4xx_ratio", "web_scan", "http_abuse"},
        )

    def test_newly_discovered_clean_containers_receive_default_banner(self):
        existing = {'name': 'existing', 'runtime': 'podman', 'security': {}}
        newborn = {'name': 'newborn', 'runtime': 'incus', 'project': 'default', 'security': {}}
        with mock.patch.dict(os.environ, {'SECURITY_MONITOR_ENABLED': 'true',
                'SECURITY_CONFIG_AUDIT_ENABLED': 'false',
                'SECURITY_PANEL_PAIRING_DETECTION_ENABLED': 'false'}), \
                mock.patch.object(agent, '_collect_access_log_stats', return_value={'enabled': False, 'readable_files': 0}), \
                mock.patch.object(agent, 'enforce_socks_auth_policy'), \
                mock.patch.object(agent, 'update_container_motd_alerts') as install:
            agent.collect_security_summary([existing], 300)
            agent.collect_security_summary([existing, newborn], 300)
        self.assertEqual([call.args[0]['name'] for call in install.call_args_list],
                         ['existing', 'existing', 'newborn'])
        self.assertEqual(install.call_args_list[-1].args[1], [])

    def test_inbound_ip_alert_requires_more_than_ten_unique_ips(self):
        container = {
            "name": "web",
            "runtime": "incus",
            "security": {"inbound_unique_ips": 10, "panel_pairing": {}},
        }
        with mock.patch.dict(
            os.environ,
            {"ALERT_INBOUND_UNIQUE_IPS": "10", "SECURITY_ACCESS_LOG_PATHS": ""},
            clear=False,
        ):
            result = agent.collect_security_summary([container], 60)
        self.assertNotIn("inbound_ip_fanout", {item["type"] for item in result["alerts"]})

    def test_container_access_log_alert_keeps_container_identity(self):
        container = {
            "name": "xboard",
            "runtime": "docker",
            "project": "",
            "security": {
                "access_log": {
                    "requests": 20,
                    "requests_per_second": 20,
                    "top_ip_requests_per_second": 0,
                    "status_4xx": 0,
                }
            },
        }
        with mock.patch.dict(
            os.environ,
            {"SECURITY_ACCESS_LOG_PATHS": "", "ALERT_CC_TOTAL_RPS": "10"},
            clear=False,
        ):
            result = agent.collect_security_summary([container], 10)
        alert = next(item for item in result["alerts"] if item["type"] == "cc_total_rps")
        self.assertEqual(alert["container_name"], "xboard")
        self.assertEqual(alert["runtime"], "docker")

    def test_suspicious_process_is_reported_for_monitored_container(self):
        process_output = "PID %CPU COMMAND COMMAND\n42 88.0 xmrig /tmp/xmrig --donate-level 1\n"
        with mock.patch.dict(
            os.environ,
            {"SECURITY_SUSPICIOUS_PROCESS_PATTERNS": "xmrig", "SECURITY_ACCESS_LOG_PATHS": ""},
            clear=False,
        ), mock.patch.object(agent, "run", return_value=process_output):
            processes = agent.collect_suspicious_processes("panel", "podman")
        container = {
            "name": "panel",
            "runtime": "podman",
            "project": "",
            "security": {"suspicious_processes": processes},
        }
        with mock.patch.dict(
            os.environ,
            {"SECURITY_ACCESS_LOG_PATHS": "", "SECURITY_AUTO_REMEDIATE_XMRIG": "true"},
            clear=False,
        ), mock.patch.object(
            agent,
            "remediate_malicious_process",
            return_value=(True, "killed_processes=1 removed_services=0 removed_configs=0"),
        ) as remediate:
            result = agent.collect_security_summary([container], 60)
        alert = next(item for item in result["alerts"] if item["type"] == "malicious_process")
        self.assertEqual(alert["severity"], "critical")
        self.assertEqual(alert["container_name"], "panel")
        self.assertEqual(alert["malicious_processes"][0]["process"], "xmrig")
        self.assertTrue(alert["automatic_remediation"]["succeeded"])
        remediate.assert_called_once()

    def test_runman_xmrig_is_auto_remediated_with_generation_safety(self):
        container = {
            "name": "01234567-89ab-cdef-0123-456789abcdef",
            "runtime": "runman",
            "project": "default",
            "instance_id": "550e8400-e29b-41d4-a716-446655440000",
            "security": {
                "suspicious_processes": [
                    {"pid": 99, "process": "xmrig", "pattern": "xmrig"}
                ]
            },
        }
        with mock.patch.dict(
            os.environ,
            {"SECURITY_ACCESS_LOG_PATHS": "", "SECURITY_AUTO_REMEDIATE_XMRIG": "true"},
            clear=False,
        ), mock.patch.object(
            agent,
            "remediate_malicious_process",
            return_value=(True, "killed_processes=1 removed_services=0 removed_configs=0"),
        ) as remediate:
            result = agent.collect_security_summary([container], 60)
        alert = next(item for item in result["alerts"] if item["type"] == "malicious_process")
        self.assertEqual(alert["severity"], "critical")
        self.assertEqual(alert["container_name"], "01234567-89ab-cdef-0123-456789abcdef")
        self.assertEqual(alert["malicious_processes"][0]["process"], "xmrig")
        self.assertTrue(alert["automatic_remediation"]["succeeded"])
        remediate.assert_called_once()
        call_action = remediate.call_args[0][0]
        self.assertEqual(call_action["runtime"], "runman")
        self.assertEqual(call_action["params"]["instance_id"], "550e8400-e29b-41d4-a716-446655440000")

    def test_remediate_malicious_process_runman_executes_guest_exec(self):
        action = {
            "runtime": "runman",
            "project": "default",
            "container_name": "01234567-89ab-cdef-0123-456789abcdef",
            "params": {
                "process_names": ["xmrig"],
                "process_pids": [1234],
                "instance_id": "550e8400-e29b-41d4-a716-446655440000",
                "process_targets": [
                    {"pid": 1234, "process": "xmrig", "pattern": "xmrig", "start_ticks": "987654"}
                ],
                "file_targets": [],
            },
        }
        with mock.patch.object(
                 agent,
                 "_runman_exec_request",
                 return_value=(True, "killed_processes=1 removed_services=0 removed_configs=0 cleanup_errors=0 matched_processes=1 signal_errors=0 remaining_processes=0"),
             ) as runner, \
             mock.patch.dict(agent._runman_instance_generations, {"01234567-89ab-cdef-0123-456789abcdef": "550e8400-e29b-41d4-a716-446655440000"}, clear=True):
            ok, output = agent.remediate_malicious_process(action)
        self.assertTrue(ok)
        self.assertIn("killed_processes=1", output)
        args = runner.call_args.args
        self.assertEqual(args[:2], (
            "01234567-89ab-cdef-0123-456789abcdef",
            "550e8400-e29b-41d4-a716-446655440000",
        ))
        self.assertIn("process_identity 1234 987654 xmrig xmrig", args[2])

    def test_remediate_malicious_process_runman_refuses_generation_mismatch(self):
        action = {
            "runtime": "runman",
            "project": "default",
            "container_name": "01234567-89ab-cdef-0123-456789abcdef",
            "params": {
                "process_names": ["xmrig"],
                "instance_id": "550e8400-e29b-41d4-a716-446655440000",
            },
        }
        with mock.patch.dict(agent._runman_instance_generations, {"01234567-89ab-cdef-0123-456789abcdef": "550e8400-e29b-41d4-a716-999999999999"}, clear=True):
            ok, message = agent.remediate_malicious_process(action)
        self.assertFalse(ok)
        self.assertIn("generation changed", message)

    def test_remediate_panel_pairing_runman_executes_guest_exec(self):
        action = {
            "runtime": "runman",
            "project": "default",
            "container_name": "01234567-89ab-cdef-0123-456789abcdef",
            "params": {
                "process_patterns": ["v2bx"],
                "process_pids": [4321],
                "config_files": ["/etc/V2bX/config.json"],
                "instance_id": "550e8400-e29b-41d4-a716-446655440000",
                "process_targets": [
                    {"pid": 4321, "process": "v2bx", "pattern": "v2bx", "start_ticks": "123456"}
                ],
                "file_targets": [
                    {
                        "path": "/etc/V2bX/config.json",
                        "generation": "1:2:3:4:5:644",
                        "kind": "config",
                    }
                ],
            },
        }
        env = {
            "SECURITY_PANEL_PROCESS_PATTERNS": "v2bx",
            "SECURITY_PANEL_CONFIG_PATHS": "/etc/V2bX/config.json",
        }
        with mock.patch.dict(os.environ, env, clear=False), \
             mock.patch.object(
                 agent,
                 "_runman_exec_request",
                 return_value=(True, "killed_processes=1 removed_services=0 removed_configs=1 cleanup_errors=0 matched_processes=1 signal_errors=0 remaining_processes=0"),
             ) as runner, \
             mock.patch.dict(agent._runman_instance_generations, {"01234567-89ab-cdef-0123-456789abcdef": "550e8400-e29b-41d4-a716-446655440000"}, clear=True):
            ok, _ = agent.remediate_panel_pairing(action)
        self.assertTrue(ok)
        args = runner.call_args.args
        self.assertEqual(args[:2], (
            "01234567-89ab-cdef-0123-456789abcdef",
            "550e8400-e29b-41d4-a716-446655440000",
        ))
        self.assertIn("process_identity 4321 123456 v2bx v2bx", args[2])
        self.assertIn("/etc/V2bX/config.json", args[2])
        self.assertIn("1:2:3:4:5:644", args[2])

    def test_runman_guarded_cleanup_supports_sysvinit_with_exact_file_identity(self):
        vm_id = "01234567-89ab-cdef-0123-456789abcdef"
        instance_id = "550e8400-e29b-41d4-a716-446655440000"
        action_params = {
            "instance_id": instance_id,
            "process_targets": [
                {"pid": 1234, "process": "xmrig", "pattern": "xmrig", "start_ticks": "987654"}
            ],
            "file_targets": [
                {"path": "/etc/init.d/xmrig", "generation": "1:2:3:4:5:755", "kind": "service"}
            ],
        }
        with mock.patch.object(
            agent, "_runman_service_file_candidates", return_value=["/etc/init.d/xmrig"]
        ), mock.patch.object(
            agent, "_runman_exec_request", return_value=(True, "removed_services=1")
        ) as runner, mock.patch.dict(
            agent._runman_instance_generations, {vm_id: instance_id}, clear=True
        ):
            ok, _ = agent._runman_guarded_cleanup(
                vm_id, "default", action_params, {"xmrig"}, set()
            )

        self.assertTrue(ok)
        script = runner.call_args.args[2]
        self.assertIn(
            "file_identity /etc/init.d/xmrig 1:2:3:4:5:755 && [ -x /etc/init.d/xmrig ] && ( (command -v update-rc.d",
            script,
        )
        self.assertIn("update-rc.d -f xmrig remove", script)
        self.assertIn("chkconfig --del xmrig", script)
        self.assertIn("file_identity /etc/init.d/xmrig 1:2:3:4:5:755 && /etc/init.d/xmrig stop", script)
        self.assertIn(
            "file_identity /etc/init.d/xmrig 1:2:3:4:5:755 && rm -f -- /etc/init.d/xmrig",
            script,
        )

    def test_docker_xmrig_is_notice_only_and_never_auto_remediated(self):
        container = {
            "name": "customer-helper",
            "runtime": "docker",
            "project": "",
            "security": {
                "suspicious_processes": [
                    {"pid": 42, "process": "xmrig", "pattern": "xmrig"}
                ]
            },
        }
        with mock.patch.dict(
            os.environ,
            {"SECURITY_ACCESS_LOG_PATHS": "", "SECURITY_AUTO_REMEDIATE_XMRIG": "true"},
            clear=False,
        ), mock.patch.object(agent, "remediate_malicious_process") as remediate:
            result = agent.collect_security_summary([container], 60)
        alert = next(item for item in result["alerts"] if item["type"] == "malicious_process")
        self.assertEqual(alert["runtime"], "docker")
        self.assertEqual(alert["automatic_remediation"], {})
        remediate.assert_not_called()

    def test_unapproved_xrayr_is_auto_remediated_but_approved_xrayr_is_not(self):
        base = {
            "name": "node",
            "runtime": "incus",
            "project": "default",
            "security": {
                "panel_pairing": {
                    "detected": True,
                    "approved": False,
                    "panel_domains": ["panel.example.net"],
                    "unapproved_domains": ["panel.example.net"],
                    "process_patterns": ["xrayr"],
                    "process_matches": [{"pid": 77, "pattern": "xrayr"}],
                    "config_files": ["/etc/XrayR/config.yml"],
                }
            },
        }
        with mock.patch.dict(
            os.environ,
            {"SECURITY_ACCESS_LOG_PATHS": "", "SECURITY_AUTO_REMEDIATE_XRAYR": "true"},
            clear=False,
        ), mock.patch.object(
            agent,
            "remediate_panel_pairing",
            return_value=(True, "killed_processes=1 removed_services=1 removed_configs=1"),
        ) as remediate:
            result = agent.collect_security_summary([base], 60)
            approved = json.loads(json.dumps(base))
            approved["security"]["panel_pairing"]["approved"] = True
            approved["security"]["panel_pairing"]["unapproved_domains"] = []
            agent.collect_security_summary([approved], 60)
        alert = next(
            item for item in result["alerts"]
            if item["type"] == "unauthorized_panel_pairing"
        )
        self.assertTrue(alert["automatic_remediation"]["succeeded"])
        self.assertEqual(remediate.call_count, 1)

    def test_render_cyber_motd_formatting(self):
        incidents = [
            {
                "type": "cc_attack",
                "timestamp": "2026-09-21 06:00:00 UTC",
                "detail": "HTTP access surge 180 req/s",
                "action": "ALERTED by Host Watcher",
                "severity": "critical",
            },
            {
                "type": "socks_weak_auth",
                "timestamp": "2026-09-21 06:10:00 UTC",
                "detail": "Weak SOCKS5 proxy detected on :9221",
                "action": "AUTO-STOPPED by Host Watcher",
                "severity": "critical",
            },
        ]
        rendered = agent.render_cyber_motd("test-container", incidents)
        self.assertIn("弗兰克托管", rendered)
        self.assertIn("https://t.me/flanker_channel", rendered)
        self.assertNotIn("COMPROMISED", rendered)
        self.assertNotIn("\033", rendered)  # Plain text by default.
        self.assertIn("尚未确认恢复", rendered)
        self.assertNotIn("test-container", rendered)
        self.assertIn("HTTP 访问异常", rendered)
        self.assertIn("代理认证风险", rendered)

    def test_build_motd_content_and_cleanup(self):
        original = "Welcome to Debian GNU/Linux 12\n\nSystem info here.\n"
        banner = "CYBERPUNK_SECURITY_BANNER_LINE"

        injected = agent._build_motd_content(original, banner)
        self.assertIn(agent.MOTD_MARKER_START, injected)
        self.assertIn(agent.MOTD_MARKER_END, injected)
        self.assertIn(banner, injected)
        self.assertIn("Welcome to Debian GNU/Linux 12", injected)

        # Update with new banner
        banner_v2 = "UPDATED_BANNER_LINE"
        updated = agent._build_motd_content(injected, banner_v2)
        self.assertIn(banner_v2, updated)
        self.assertNotIn(banner, updated)
        self.assertIn("Welcome to Debian GNU/Linux 12", updated)

        # Self-heal / cleanup
        cleaned = agent._build_motd_content(updated, "")
        self.assertNotIn(agent.MOTD_MARKER_START, cleaned)
        self.assertNotIn(agent.MOTD_MARKER_END, cleaned)
        self.assertNotIn(banner_v2, cleaned)
        self.assertEqual(cleaned.strip(), original.strip())

    def test_update_container_motd_alerts_lifecycle(self):
        banner = agent.security_banner
        with tempfile.TemporaryDirectory() as directory, mock.patch.dict(os.environ, {"SECURITY_MOTD_STATE_FILE": os.path.join(directory, "state.json")}):
            banner.incidents.clear()
            banner._checks.clear()
            content = ["Welcome to Ubuntu 24.04 LTS\\n"]
            def write(pid, text, **kwargs):
                merged = banner.merge(content[0], text)
                changed = merged != content[0]
                content[0] = merged
                return changed
            c = {"name": "test", "runtime": "incus", "project": "default", "pid": 99999}
            alerts = [{"type": "socks_weak_auth", "severity": "critical", "message": "No auth", "socks_auth_enforcement": {"succeeded": True}}]
            with mock.patch.object(banner, "write_proc", side_effect=write), mock.patch.object(agent, "_checked_banner_exec", return_value=(True, "printmotd yes")):
                self.assertTrue(agent.update_container_motd_alerts(c, alerts))
                self.assertIn("已执行处理，等待复查确认", content[0])
                self.assertNotIn("COMPROMISED", content[0])
                self.assertIn("Welcome to Ubuntu 24.04 LTS", content[0])
                now = time.time()
                c['security']['socks_proxy'] = {'detected': False}
                with mock.patch.object(banner.time, "time", return_value=now+60):
                    agent.update_container_motd_alerts(c, [])
                with mock.patch.object(banner.time, "time", return_value=now+120):
                    agent.update_container_motd_alerts(c, [])
                with mock.patch.object(banner.time, "time", return_value=now+90000):
                    self.assertTrue(agent.update_container_motd_alerts(c, []))
                self.assertIn("目前容器无异常", content[0])
                self.assertIn("历史告警 · 已恢复", content[0])
                self.assertIn("已恢复", content[0])
                self.assertIn("Welcome to Ubuntu 24.04 LTS", content[0])
            banner.incidents.clear()

    def test_format_buyer_notification(self):
        subject, message = agent.format_buyer_notification(
            "CloudCone 洛杉矶 DC02",
            "61736e1d9d7b",
            "检测到暴露公网的无认证 / 弱口令 SOCKS5 代理 (已自动拦截)",
        )
        self.assertEqual(subject, "⚠️【节点安全告警】CloudCone 洛杉矶 DC02")
        self.assertIn("📦 容器 ID ：61736e1d9d7b", message)
        self.assertIn("⚠️ 异常问题：检测到暴露公网的无认证 / 弱口令 SOCKS5 代理 (已自动拦截)", message)
        self.assertIn("💡 处置提示：请及时登录排查。已记录日志，如有持续滥用会导致删鸡。", message)

    def test_notify_buyers_of_critical_alert_cooldown_and_dispatch(self):
        old_mem = agent._memory_buyer_notify_record
        env_patch = mock.patch.dict(os.environ, {"NARWHAL_BUYER_NOTIFY_OWNER": "standalone"})
        env_patch.start()
        try:
            agent._memory_buyer_notify_record = {}
            with mock.patch.object(agent, "_set_last_buyer_notify_record", side_effect=lambda rec: setattr(agent, "_memory_buyer_notify_record", rec)):
                # 1. Missing api key: should skip
                ok, reason = agent.notify_buyers_of_critical_alert(
                    "Node1", "00000000-0000-0000-0000-000000000001", "c1", "test issue", api_key=""
                )
                self.assertFalse(ok)
                self.assertIn("NARWHAL_API_KEY is not configured", reason)

                # 2. Successful dispatch
                mock_resp = mock.Mock()
                mock_resp.status_code = 200
                mock_resp.text = '{"code": 0, "msg": "ok"}'

                with mock.patch("requests.post", return_value=mock_resp) as mock_post:
                    ok, msg = agent.notify_buyers_of_critical_alert(
                        "Node1",
                        "00000000-0000-0000-0000-000000000001",
                        "c1",
                        "test issue",
                        api_key="test_key_123",
                        api_url="https://api.example.com/api/v1",
                    )
                    self.assertTrue(ok)
                    self.assertEqual(mock_post.call_count, 1)
                    args, kwargs = mock_post.call_args
                    self.assertEqual(args[0], "https://api.example.com/api/v1/machines/00000000-0000-0000-0000-000000000001/notify-buyers")
                    self.assertEqual(kwargs["headers"]["Authorization"], "Bearer test_key_123")
                    self.assertIn("⚠️【节点安全告警】Node1", kwargs["json"]["subject"])
                    self.assertIn("📦 容器 ID ：c1", kwargs["json"]["message"])

                    # 3. Second call immediately: should be suppressed by 24h cooldown
                    ok2, msg2 = agent.notify_buyers_of_critical_alert(
                        "Node1",
                        "00000000-0000-0000-0000-000000000001",
                        "c1",
                        "test issue 2",
                        api_key="test_key_123",
                    )
                    self.assertFalse(ok2)
                    self.assertIn("24h cooldown", msg2)
                    self.assertEqual(mock_post.call_count, 1) # Not called again
        finally:
            agent._memory_buyer_notify_record = old_mem
            env_patch.stop()


    def test_tcp_udp_traffic_separation_rates(self):
        # 1. Test derivation with packet datagrams
        key = "podman::c_net_test"
        counters1 = {
            "Tcp_InSegs": 1000,
            "Tcp_OutSegs": 2000,
            "Udp_InDatagrams": 3000,
            "Udp_OutDatagrams": 6000,
        }
        counters2 = {
            "Tcp_InSegs": 1100,  # +100
            "Tcp_OutSegs": 2200,  # +200
            "Udp_InDatagrams": 3300,  # +300
            "Udp_OutDatagrams": 6600,  # +600
        }
        with mock.patch("time.time", side_effect=[100.0, 102.0]):
            agent._derive_protocol_rates(key, counters1, 1000000.0, 2000000.0)
            rates = agent._derive_protocol_rates(key, counters2, 1000000.0, 2000000.0)

            # Inbound: 100 TCP pkts, 300 UDP pkts -> 1:3 ratio
            self.assertAlmostEqual(rates["tcp_rx_bps"], 250000.0, places=0)
            self.assertAlmostEqual(rates["udp_rx_bps"], 750000.0, places=0)
            # Outbound: 200 TCP pkts, 600 UDP pkts -> 1:3 ratio
            self.assertAlmostEqual(rates["tcp_tx_bps"], 500000.0, places=0)
            self.assertAlmostEqual(rates["udp_tx_bps"], 1500000.0, places=0)

        # 2. Test derivation with TcpExt octets
        key_oct = "podman::c_oct_test"
        c_oct1 = {
            "TcpExt_TCPInDataOctets": 100000,
            "TcpExt_TCPOutDataOctets": 200000,
            "Tcp_InSegs": 100,
            "Tcp_OutSegs": 200,
            "Udp_InDatagrams": 10,
            "Udp_OutDatagrams": 20,
        }
        c_oct2 = {
            "TcpExt_TCPInDataOctets": 300000,  # +200,000 bytes in 2s -> 100,000 B/s
            "TcpExt_TCPOutDataOctets": 500000,  # +300,000 bytes in 2s -> 150,000 B/s
            "Tcp_InSegs": 200,
            "Tcp_OutSegs": 400,
            "Udp_InDatagrams": 20,
            "Udp_OutDatagrams": 40,
        }
        with mock.patch("time.time", side_effect=[200.0, 202.0]):
            agent._derive_protocol_rates(key_oct, c_oct1, 150000.0, 200000.0)
            rates_oct = agent._derive_protocol_rates(key_oct, c_oct2, 150000.0, 200000.0)

            # TCP rx = 100,000 B/s, total rx = 150,000 B/s -> UDP rx = 50,000 B/s
            self.assertEqual(rates_oct["tcp_rx_bps"], 100000.0)
            self.assertEqual(rates_oct["udp_rx_bps"], 50000.0)
            # TCP tx = 150,000 B/s, total tx = 200,000 B/s -> UDP tx = 50,000 B/s
            self.assertEqual(rates_oct["tcp_tx_bps"], 150000.0)
            self.assertEqual(rates_oct["udp_tx_bps"], 50000.0)

    def test_hy2_indicators_detection(self):
        # 1. Process detection
        ps_output = "101 hysteria /usr/local/bin/hysteria server -c /etc/hysteria/config.yaml\n"
        with mock.patch.object(agent, "run", return_value=ps_output):
            indicators = agent.collect_hy2_indicators("c_hy2", "podman", "")
            self.assertTrue(indicators["detected"])
            self.assertEqual(indicators["confidence"], "confirmed")
            self.assertEqual(indicators["process"], "hysteria")
            self.assertEqual(indicators["pid"], 101)

        # 2. Behavioral UDP QUIC high concurrency pattern
        with mock.patch.object(agent, "run", return_value="1 init /sbin/init\n"):
            udp_ips = {f"1.1.1.{i}": 2 for i in range(35)} # 35 unique IPs, 70 concurrency
            rates = {"udp_rx_bps": 500000.0, "udp_tx_bps": 500000.0, "tcp_rx_bps": 10000.0, "tcp_tx_bps": 10000.0}
            indicators = agent.collect_hy2_indicators(
                "c_suspect", "podman", "",
                udp_ip_counter=udp_ips,
                protocol_rates=rates,
            )
            self.assertTrue(indicators["detected"])
            self.assertEqual(indicators["confidence"], "suspected")
            self.assertEqual(indicators["udp_concurrency"], 70)

    def test_traffic_imbalance_and_hy2_alerts(self):
        containers = [
            {
                "name": "imbalanced_tx",
                "runtime": "podman",
                "project": "",
                "net_rx_bps": 100000.0,      # ~100 KB/s
                "net_tx_bps": 20000000.0,    # ~20 MB/s (200x imbalance!)
                "conn_count": 10,
                "security": {},
            },
            {
                "name": "idle_container",
                "runtime": "podman",
                "project": "",
                "net_rx_bps": 100.0,
                "net_tx_bps": 0.0,           # High ratio but only 100 B/s (under 2MB/s threshold)
                "conn_count": 2,
                "security": {},
            },
            {
                "name": "hy2_container",
                "runtime": "podman",
                "project": "",
                "net_rx_bps": 5000000.0,
                "net_tx_bps": 5000000.0,
                "conn_count": 100,
                "security": {
                    "hy2_protocol": {
                        "detected": True,
                        "confidence": "confirmed",
                        "udp_concurrency": 80,
                        "unique_remote_ips": 45,
                    }
                },
            }
        ]

        sec_result = agent.collect_security_summary(containers, 15.0)
        alerts = sec_result.get("alerts", [])
        types = [a["type"] for a in alerts]
        containers_alerted = {a["container_name"]: a for a in alerts}

        # imbalanced_tx should trigger traffic_imbalance
        self.assertIn("traffic_imbalance", types)
        imb_alert = containers_alerted.get("imbalanced_tx")
        self.assertIn("出栈严重高于入栈", imb_alert["title"])
        self.assertIn("流量失衡比值", imb_alert["message"])
        self.assertTrue(containers[0]["alerts"]["traffic_imbalance"])
        self.assertEqual(containers[0]["alerts"]["traffic_imbalance_direction"], "outbound_heavy")

        # idle_container should NOT trigger traffic_imbalance because volume < 2MB/s
        self.assertNotIn("idle_container", containers_alerted)

        # hy2_container should trigger hy2_high_concurrency
        self.assertIn("hy2_high_concurrency", types)
        hy2_alert = containers_alerted.get("hy2_container")
        self.assertIsNotNone(hy2_alert)
        self.assertEqual(hy2_alert["value"], 80)
        self.assertTrue(containers[2]["alerts"]["hy2_detected"])

    def test_hy2_compound_throttle_and_laddered_penalties(self):
        # Clear throttle state before test
        agent._hy2_throttle_states.clear()
        clock = mock.patch.object(agent.time, 'time', return_value=time.time())
        mocked_time = clock.start()
        self.addCleanup(clock.stop)
        for method in ('apply_udp_throttle', 'release_udp_throttle'):
            patcher = mock.patch.object(agent, method, return_value=(True, 'ok'))
            patcher.start()
            self.addCleanup(patcher.stop)
        def sample(containers, interval):
            mocked_time.return_value += 100
            return agent.collect_security_summary(containers, interval)

        # 1. Balanced traffic exemption test
        # 50 Mbps bandwidth, but ratio is 1.1x (balanced), concurrency 300
        balanced_container = {
            "name": "c_balanced",
            "runtime": "podman",
            "project": "",
            "net_rx_bps": 50000000.0,
            "net_tx_bps": 45000000.0,
            "conn_count": 300,
            "security": {
                "hy2_protocol": {
                    "detected": True,
                    "confidence": "confirmed",
                    "udp_concurrency": 300,
                }
            },
        }
        for _ in range(5):
            res = sample([balanced_container], 15.0)
        self.assertFalse(balanced_container.get("alerts", {}).get("udp_throttled", False))
        self.assertNotIn("c_balanced", [a.get("container_name") for a in res.get("alerts", []) if a.get("type") == "hy2_abnormal_throttle"])

        # 2. Low concurrency exemption test (concurrency 80 < 150)
        low_conn_container = {
            "name": "c_low_conn",
            "runtime": "podman",
            "project": "",
            "net_rx_bps": 500000.0,
            "net_tx_bps": 30000000.0, # 60x imbalance, 30 Mbps
            "conn_count": 80,
            "security": {
                "hy2_protocol": {
                    "detected": True,
                    "confidence": "confirmed",
                    "udp_concurrency": 80,
                }
            },
        }
        for _ in range(5):
            res = sample([low_conn_container], 15.0)
        self.assertFalse(low_conn_container.get("alerts", {}).get("udp_throttled", False))

        # 3. Compound violation test: high bandwidth (30Mbps) + high asymmetry (60x) + high concurrency (200 >= 150)
        abusive_container = {
            "name": "c_abusive",
            "runtime": "podman",
            "project": "",
            "pid": 1234,
            "net_rx_bps": 500000.0,
            "net_tx_bps": 30000000.0,
            "conn_count": 200,
            "security": {
                "hy2_protocol": {
                    "detected": True,
                    "confidence": "confirmed",
                    "udp_concurrency": 200,
                }
            },
        }

        # Cycle 1: consecutive count = 1, not throttled yet
        sample([abusive_container], 15.0)
        self.assertFalse(abusive_container.get("alerts", {}).get("udp_throttled", False))

        # Cycle 2: consecutive count = 2, not throttled yet
        sample([abusive_container], 15.0)
        self.assertFalse(abusive_container.get("alerts", {}).get("udp_throttled", False))

        # Cycle 3: consecutive count = 3, FIRST penalty triggered (10Mbps for 1 hour = 3600s)
        sample([abusive_container], 15.0)
        self.assertTrue(abusive_container.get("alerts", {}).get("udp_throttled"))
        self.assertEqual(abusive_container["alerts"]["udp_throttle_rate_mbps"], 10)
        self.assertEqual(abusive_container["alerts"]["udp_throttle_violation_count"], 1)
        self.assertGreaterEqual(abusive_container["alerts"]["udp_throttle_remaining_seconds"], 3590)

        # 4. Auto-release test: simulate time elapse past throttled_until
        state_key = "podman::c_abusive"
        self.assertIn(state_key, agent._hy2_throttle_states)
        # Advance time by setting throttled_until in the past
        agent._hy2_throttle_states[state_key]["throttled_until"] = time.time() - 10
        sample([abusive_container], 15.0)
        # Should be auto-released
        self.assertFalse(agent._hy2_throttle_states[state_key]["is_throttled"])

        # 5. Second penalty escalation within 24h: 10Mbps for 4 hours (14400s)
        # Need 3 more cycles
        for _ in range(3):
            sample([abusive_container], 15.0)
        self.assertTrue(abusive_container.get("alerts", {}).get("udp_throttled"))
        self.assertEqual(abusive_container["alerts"]["udp_throttle_rate_mbps"], 10)
        self.assertEqual(abusive_container["alerts"]["udp_throttle_violation_count"], 2)
        self.assertGreaterEqual(abusive_container["alerts"]["udp_throttle_remaining_seconds"], 14390)

        # 6. Third penalty escalation within 24h: 5Mbps for 24 hours (86400s) + critical severity
        agent._hy2_throttle_states[state_key]["throttled_until"] = time.time() - 10
        sample([abusive_container], 15.0)
        for _ in range(3):
            res = sample([abusive_container], 15.0)
        self.assertTrue(abusive_container.get("alerts", {}).get("udp_throttled"))
        self.assertEqual(abusive_container["alerts"]["udp_throttle_rate_mbps"], 5)
        self.assertEqual(abusive_container["alerts"]["udp_throttle_violation_count"], 3)
        self.assertGreaterEqual(abusive_container["alerts"]["udp_throttle_remaining_seconds"], 86390)
        throttle_alerts = [a for a in res.get("alerts", []) if a.get("type") == "hy2_abnormal_throttle"]
        self.assertTrue(len(throttle_alerts) > 0)
        self.assertEqual(throttle_alerts[0]["severity"], "critical")

    def test_apply_and_release_udp_throttle_commands(self):
        with patch.object(agent, "_run_action_command", return_value=(True, "ok")) as mock_cmd:
            ok, msg = agent.apply_udp_throttle("podman", "test_box", pid=999, rate_mbps=10)
            self.assertTrue(ok)
            self.assertIn("applied 10Mbps UDP throttle", msg)
            # Verify nsenter was called with tc commands matching IP proto 17
            called_cmd = mock_cmd.call_args[0][0]
            self.assertEqual(called_cmd[0], "nsenter")
            self.assertEqual(called_cmd[2], "999")
            self.assertIn("ip protocol 17", called_cmd[6])
            self.assertIn("rate 10mbit", called_cmd[6])

            # Test release
            ok, msg = agent.release_udp_throttle("podman", "test_box", pid=999)
            self.assertTrue(ok)
            self.assertIn("released UDP throttle", msg)
            rel_cmd = mock_cmd.call_args[0][0]
            self.assertIn("tc qdisc del dev eth0 root", rel_cmd[6])

    def test_execute_security_action_udp_throttle(self):
        agent._hy2_throttle_states.clear()
        with patch.object(agent, "apply_udp_throttle", return_value=(True, "ok")), \
             patch.object(agent, "release_udp_throttle", return_value=(True, "ok")):
            # Test apply action
            ok, msg = agent.execute_security_action({
                "action_type": "apply_udp_throttle",
                "runtime": "podman",
                "container_name": "target_box",
                "project": "",
                "params": {"rate_mbps": 10, "duration": 3600, "pid": 100},
            })
            self.assertTrue(ok)
            key = "podman::target_box"
            self.assertTrue(agent._hy2_throttle_states[key]["is_throttled"])

            # Test release action
            ok, msg = agent.execute_security_action({
                "action_type": "release_udp_throttle",
                "runtime": "podman",
                "container_name": "target_box",
                "project": "",
                "params": {"pid": 100},
            })
            self.assertTrue(ok)
            self.assertFalse(agent._hy2_throttle_states[key]["is_throttled"])

    def test_collect_container_execution_safety(self):
        result = agent.collect_container(
            name="safe-container",
            container_id="safe-id-123",
            runtime="podman",
            runtime_name="podman",
            instance_id="inst-456",
        )
        self.assertEqual(result.get("name"), "safe-container")
        self.assertEqual(result.get("id"), "safe-id-123")

    def test_security_summary_hy2_traffic_direction_safety(self):
        container = {
            "name": "hy2-box",
            "runtime": "podman",
            "project": "",
            "net_rx_bps": 25000000.0,
            "net_tx_bps": 5000000.0,
            "security": {
                "hy2_protocol": {
                    "detected": True,
                    "confidence": "high",
                    "udp_concurrency": 200,
                    "unique_remote_ips": 150,
                },
                "socket_security": {},
            },
        }
        # Should not raise NameError for traffic_direction
        summary = agent.collect_security_summary([container], 60.0)
        self.assertIsInstance(summary, dict)



if __name__ == "__main__":
    unittest.main()



