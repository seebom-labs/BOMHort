"""Run with python3 -m unittest discover -s deploy/helm/tests -v.

The UI image is built on nginx-unprivileged (uid 101), which cannot bind port 80,
so the "restricted" Pod Security Standard works. The port has to agree in four
places: the image's nginx template, the chart's nginx ConfigMap (which replaces
that template), the container port and the compose mapping. These tests read the
files directly, so they do not need helm.
"""

from pathlib import Path
import re
import unittest


ROOT = Path(__file__).resolve().parents[3]
PORT = 8080


def listen_ports(path):
    return [int(p) for p in re.findall(r"^\s*listen\s+(\d+);", path.read_text(), re.M)]


class UIPortTest(unittest.TestCase):
    def test_image_template_listens_on_unprivileged_port(self):
        self.assertEqual(listen_ports(ROOT / "ui/nginx.conf.template"), [PORT])

    def test_chart_configmap_listens_on_unprivileged_port(self):
        configmap = ROOT / "deploy/helm/bomhort/templates/configmap-nginx.yaml"
        self.assertEqual(listen_ports(configmap), [PORT])

    def test_container_port_matches(self):
        deployment = (ROOT / "deploy/helm/bomhort/templates/deployment-ui.yaml").read_text()
        self.assertEqual(re.findall(r"containerPort:\s*(\d+)", deployment), [str(PORT)])

    def test_compose_maps_to_unprivileged_port(self):
        compose = (ROOT / "docker-compose.yml").read_text()
        self.assertIn(f'"8090:{PORT}"', compose)

    def test_dockerfile_serves_as_non_root(self):
        dockerfile = (ROOT / "ui/Dockerfile").read_text()
        self.assertRegex(dockerfile, r"(?m)^FROM nginxinc/nginx-unprivileged:")
        self.assertRegex(dockerfile, rf"(?m)^EXPOSE {PORT}$")
        self.assertEqual(dockerfile.strip().splitlines()[-3:-1], ["USER 101", f"EXPOSE {PORT}"])


if __name__ == "__main__":
    unittest.main()
