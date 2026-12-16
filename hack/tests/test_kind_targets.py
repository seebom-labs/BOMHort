"""The Kind targets must work from a fresh clone (#719).

local/ is git-ignored, so nothing a kind-* target needs may live only there.
"""

import os
import re
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
MAKEFILE = (ROOT / "Makefile").read_text()


def recipe(target):
    match = re.search(rf"^{target}:.*\n((?:\t.*\n)+)", MAKEFILE, re.M)
    if not match:
        raise AssertionError(f"no recipe for {target}")
    return match.group(1)


class KindTargetsTests(unittest.TestCase):
    def test_up_and_down_run_committed_scripts(self):
        for target, script in (
            ("kind-up", "hack/kind/setup.sh"),
            ("kind-down", "hack/kind/teardown.sh"),
        ):
            with self.subTest(target=target):
                self.assertIn(f"./{script}", recipe(target))
                self.assertTrue(os.access(ROOT / script, os.X_OK), script)

    def test_deploy_falls_back_to_committed_values(self):
        body = recipe("kind-deploy")
        self.assertNotIn("-f local/", body)
        self.assertIn('-f "$(KIND_VALUES)"', body)
        self.assertIn("examples/kind/values-kind.yaml", MAKEFILE)

    def test_kind_config_maps_the_documented_ports(self):
        config = (ROOT / "examples/kind/kind-config.yaml").read_text()
        values = (ROOT / "examples/kind/values-kind.yaml").read_text()
        for node_port, host_port in (("30081", "8080"), ("30080", "8090")):
            with self.subTest(node_port=node_port):
                self.assertIn(f"nodePort: {node_port}", values)
                self.assertRegex(
                    config,
                    rf"containerPort: {node_port}\s+hostPort: {host_port}\b",
                )


if __name__ == "__main__":
    unittest.main()
