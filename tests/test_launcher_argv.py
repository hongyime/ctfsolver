"""Windows launcher argv contract: stub uv captures argv + env, no real streamlit."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


@unittest.skipIf(os.name != "nt", "start_full.bat runs on Windows")
class LauncherArgvTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="ctf_launcher_")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        shutil.copyfile(ROOT / "start_full.bat", self.root / "start_full.bat")
        self.bin = self.root / "bin"
        self.bin.mkdir()
        self.log = self.root / "calls.jsonl"

        capture = self.bin / "capture.py"
        capture.write_text(
            "import json, os, sys\n"
            "keys=['CTF_WORKDIR','CTFTOOLKIT_WORKSPACE','CTFTOOLKIT_DB_PATH',"
            "'CTF_HARNESS_AGENT_MCP_URL']\n"
            "with open(os.environ['TEST_CALL_LOG'],'a',encoding='utf-8') as f:\n"
            "    f.write(json.dumps({'args':sys.argv[1:],"
            "'env':{k:os.environ.get(k) for k in keys}})+'\\n')\n",
            encoding="utf-8",
        )
        (self.bin / "uv.cmd").write_text(
            '@echo off\r\n"' + sys.executable + '" "' + str(capture) + '" %*\r\n',
            encoding="utf-8",
        )

        self.env = os.environ.copy()
        for key in (
            "CTF_WORKDIR", "CTFTOOLKIT_WORKSPACE", "CTFTOOLKIT_DB_PATH",
            "CTFTOOLKIT_DOWNLOADS", "CTF_HARNESS_AGENT_MCP_URL", "MCP_PORT",
        ):
            self.env.pop(key, None)
        self.env.update(
            PATH=str(self.bin) + os.pathsep + self.env["PATH"],
            TEST_CALL_LOG=str(self.log),
            CTF_HARNESS_START_AGENT_MCP="0",
        )

    def run_launcher(self, *args):
        self.log.unlink(missing_ok=True)
        result = subprocess.run(
            ["cmd", "/c", str(self.root / "start_full.bat"), *args],
            cwd=self.temp.name, env=self.env, capture_output=True, text=True, timeout=30,
        )
        if not self.log.exists():
            return result, []
        calls = [json.loads(line) for line in self.log.read_text(encoding="utf-8").splitlines()]
        return result, calls

    def test_workdir_and_port_consumed_spaced_path_intact(self):
        workdir = str(self.root / "my ctf workdir")
        result, calls = self.run_launcher(
            "--workdir", workdir, "--port", "8123", "--server.port", "8502",
        )
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        self.assertEqual(len(calls), 1)
        argv = calls[0]["args"]
        self.assertNotIn("--workdir", argv)
        self.assertNotIn("--port", argv)
        self.assertNotIn(workdir, argv)
        self.assertEqual(argv[-2:], ["--server.port", "8502"])
        self.assertEqual(calls[0]["env"]["CTF_WORKDIR"], workdir)
        self.assertEqual(calls[0]["env"]["CTFTOOLKIT_WORKSPACE"], workdir)
        self.assertEqual(calls[0]["env"]["CTF_HARNESS_AGENT_MCP_URL"], "http://127.0.0.1:8123/mcp")

    def test_reversed_flag_order(self):
        workdir = str(self.root / "another spaced path")
        result, calls = self.run_launcher("--port", "8001", "--workdir", workdir)
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        self.assertEqual(len(calls), 1)
        self.assertNotIn("--workdir", calls[0]["args"])
        self.assertNotIn("--port", calls[0]["args"])
        self.assertEqual(calls[0]["env"]["CTF_WORKDIR"], workdir)
        self.assertEqual(calls[0]["env"]["CTF_HARNESS_AGENT_MCP_URL"], "http://127.0.0.1:8001/mcp")

    def test_port_only_uses_env_workdir(self):
        workdir = str(self.root / "env workdir")
        self.env["CTF_WORKDIR"] = workdir
        result, calls = self.run_launcher("--port", "8002")
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        self.assertEqual(len(calls), 1)
        self.assertNotIn("--port", calls[0]["args"])
        self.assertEqual(calls[0]["env"]["CTF_WORKDIR"], workdir)
        self.assertEqual(calls[0]["env"]["CTF_HARNESS_AGENT_MCP_URL"], "http://127.0.0.1:8002/mcp")

    def test_missing_workdir_exits_1_without_launching(self):
        result, calls = self.run_launcher()
        self.assertEqual(result.returncode, 1)
        self.assertIn("No working directory set", result.stdout + result.stderr)
        self.assertEqual(calls, [])


if __name__ == "__main__":
    unittest.main()
