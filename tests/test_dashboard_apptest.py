"""Hermetic Streamlit AppTest smoke of the real streamlit_app.py entrypoint."""
import os
from pathlib import Path
import tempfile
import unittest

from streamlit.testing.v1 import AppTest

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "streamlit_app.py"


class DashboardAppTest(unittest.TestCase):
    def test_entrypoint_runs_without_exceptions(self):
        original_cwd = os.getcwd()
        temp = tempfile.TemporaryDirectory(prefix="ctf_apptest_")
        self.addCleanup(temp.cleanup)
        self.addCleanup(os.chdir, original_cwd)
        workdir = Path(temp.name)

        # Hermetic env: no real ~/.ctfsolver/config.json, no real .env workdir.
        for key in (
            "CTFTOOLKIT_WORKSPACE", "CTFTOOLKIT_DB_PATH", "CTFTOOLKIT_DOWNLOADS",
            "CTF_HARNESS_AGENT_MCP_URL", "CTFD_TOKEN", "ANTHROPIC_API_KEY",
            "OPENAI_API_KEY",
        ):
            os.environ.pop(key, None)
        os.environ["CTF_WORKDIR"] = str(workdir)
        os.environ["CTFSOLVER_CONFIG"] = str(workdir / "missing" / "config.json")
        os.environ["CTF_HARNESS_START_AGENT_MCP"] = "0"
        os.chdir(workdir)

        at = AppTest.from_file(str(APP))
        at.run(timeout=60)

        self.assertEqual(at.exception, [], [e.value for e in at.exception])
        self.assertIn("Workspace", [t.label for t in at.sidebar.text_input])
        self.assertTrue((workdir / "challenges").is_dir())


if __name__ == "__main__":
    unittest.main()
