"""The schema-migration Job is named after what it runs, not the Helm revision.

Argo CD renders the chart with `helm template`, where .Release.Revision is
always 1. The Job was therefore always `<release>-migrate-1`: created once,
never re-run when a release added migrations (production ran 0.8.0 code
against a 0.7 schema), and every later change to its immutable pod template
failed the Argo sync. These tests pin the replacement:

- the name is stable for identical input,
- it changes when a migration file or the Job spec changes (new Job runs),
- the password comes from userPasswordSecret when that is enabled,
- the Job fails instead of hanging,
- it is an ordinary resource, not a Helm hook: a pre-install hook runs before
  its ConfigMap, Secret and ClickHouse exist.

Run with python3 -m unittest discover -s deploy/helm/tests -v (requires helm).
"""

import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[3]
CHART = ROOT / "deploy/helm/bomhort"


def render(chart=CHART, values=None, release="test"):
    with tempfile.TemporaryDirectory() as directory:
        values_file = Path(directory) / "values.json"
        values_file.write_text(json.dumps(values or {}))
        result = subprocess.run(
            ["helm", "template", release, str(chart), "-f", str(values_file),
             "--show-only", "templates/job-migrate.yaml"],
            cwd=ROOT, text=True, capture_output=True, check=False,
        )
    if result.returncode != 0:
        raise AssertionError(result.stderr)
    return result.stdout


def job_name(output):
    match = re.search(r"^  name: (\S+)$", output, re.MULTILINE)
    assert match, output
    return match.group(1)


class MigrateJobNameTest(unittest.TestCase):
    def test_name_does_not_use_the_release_revision(self):
        self.assertRegex(job_name(render()), r"^test-migrate-[0-9a-f]{10}$")

    def test_name_is_stable_for_identical_input(self):
        self.assertEqual(job_name(render()), job_name(render()))

    def test_name_changes_with_the_job_spec(self):
        image = "docker.io/clickhouse/clickhouse-server:25.3"
        changed = render(values={"clickhouse": {"installation": {"podTemplate": {"containerImage": image}}}})
        self.assertIn(image, changed)
        self.assertNotEqual(job_name(render()), job_name(changed))

    def test_name_changes_when_a_migration_is_added(self):
        with tempfile.TemporaryDirectory() as directory:
            chart = Path(directory) / "bomhort"
            shutil.copytree(CHART, chart)
            before = job_name(render(chart))
            (chart / "migrations/999_test.up.sql").write_text(
                "ALTER TABLE sboms ADD COLUMN IF NOT EXISTS test String DEFAULT '';\n")
            after = render(chart)
        self.assertIn("999_test.up.sql", after)
        self.assertNotEqual(before, job_name(after))

    def test_name_changes_when_a_migration_is_edited(self):
        with tempfile.TemporaryDirectory() as directory:
            chart = Path(directory) / "bomhort"
            shutil.copytree(CHART, chart)
            before = job_name(render(chart))
            first = sorted((chart / "migrations").glob("*.sql"))[0]
            first.write_text(first.read_text() + "\n-- edited\n")
            self.assertNotEqual(before, job_name(render(chart)))

    def test_name_fits_a_kubernetes_name(self):
        self.assertLessEqual(len(job_name(render(release="bomhort"))), 63)

    def test_job_is_not_a_hook(self):
        self.assertNotIn("helm.sh/hook", render())


class MigrateJobPasswordTest(unittest.TestCase):
    def test_chart_secret_by_default(self):
        output = render()
        self.assertIn("name: test-secret", output)
        self.assertIn("key: CLICKHOUSE_PASSWORD", output)

    def test_user_password_secret_when_enabled(self):
        # The chart renders no <release>-secret in this mode, so the Job must
        # not reference it.
        output = render(values={"clickhouse": {"userPasswordSecret": {
            "enabled": True, "secretName": "clickhouse-password", "key": "password"}}})
        self.assertIn("name: clickhouse-password", output)
        self.assertIn("key: password", output)
        self.assertNotIn("test-secret", output)


class MigrateJobFailsVisiblyTest(unittest.TestCase):
    def script(self):
        result = subprocess.run(
            ["helm", "template", "test", str(CHART),
             "--show-only", "templates/configmap-migrations.yaml"],
            cwd=ROOT, text=True, capture_output=True, check=True,
        )
        return result.stdout

    def test_active_deadline_default_and_override(self):
        self.assertIn("activeDeadlineSeconds: 3600", render())
        self.assertIn("activeDeadlineSeconds: 600",
                      render(values={"migrations": {"activeDeadlineSeconds": 600}}))

    def test_wait_loop_is_bounded(self):
        script = self.script()
        self.assertIn('if [ "$tries" -ge 100 ]; then', script)
        # The client's error is kept, not discarded, so the log says why.
        self.assertNotIn('--query="SELECT 1" >/dev/null', script)
        self.assertIn("ingestion_queue_created_at_datetime64", script)

    def test_rejected_credentials_fail_at_once(self):
        script = self.script()
        self.assertIn("*AUTHENTICATION_FAILED*|*UNKNOWN_USER*|*REQUIRED_PASSWORD*)", script)


def extract_script(rendered, key):
    lines = rendered.splitlines()
    header = f"  {key}: |"
    for index, line in enumerate(lines):
        if line == header:
            body = []
            for entry in lines[index + 1:]:
                if entry == "":
                    body.append("")
                elif entry.startswith("    "):
                    body.append(entry[4:])
                else:
                    break
            return "\n".join(body).rstrip("\n") + "\n"
    raise AssertionError(f"missing {key} in rendered manifest")


def render_template(template, values=None):
    with tempfile.TemporaryDirectory() as directory:
        values_file = Path(directory) / "values.json"
        values_file.write_text(json.dumps(values or {}))
        result = subprocess.run(
            ["helm", "template", "test", str(CHART), "-f", str(values_file),
             "--show-only", template],
            cwd=ROOT, text=True, capture_output=True, check=False,
        )
    if result.returncode != 0:
        raise AssertionError(result.stderr)
    return result.stdout


class MigrateScriptPasswordTest(unittest.TestCase):
    def run_with_stub(self, script_text, env_overrides, stub_body, replace_migrations=False):
        with tempfile.TemporaryDirectory() as directory:
            tmp = Path(directory)
            bin_dir = tmp / "bin"
            bin_dir.mkdir()
            log_file = tmp / "calls.jsonl"
            stub = bin_dir / "clickhouse-client"
            stub.write_text(
                "#!/bin/sh\n"
                + f'{sys.executable} -c \'import json, os, sys; open(os.environ["STUB_LOG_FILE"], "a").write(json.dumps(sys.argv[1:]) + "\\n")\' "$@"\n'
                + stub_body
            )
            stub.chmod(stub.stat().st_mode | stat.S_IEXEC)

            if replace_migrations:
                mig_dir = tmp / "migrations"
                mig_dir.mkdir()
                (mig_dir / "001_test.up.sql").write_text("SELECT 1;\n")
                (mig_dir / "028_ingestion_queue_created_at_datetime64.up.sql").write_text("SELECT 1;\n")
                script_text = script_text.replace("/migrations/*.sql", f"{mig_dir}/*.sql")

            script_file = tmp / "run.sh"
            script_file.write_text(script_text)

            syntax = subprocess.run(["sh", "-n", str(script_file)], text=True, capture_output=True, check=False)
            self.assertEqual(syntax.returncode, 0, syntax.stderr)

            env = os.environ.copy()
            env["PATH"] = f"{bin_dir}:{env['PATH']}"
            env["STUB_LOG_FILE"] = str(log_file)
            env.update(env_overrides)
            proc = subprocess.run(["sh", str(script_file)], env=env, text=True, capture_output=True, check=False)
            self.assertEqual(proc.returncode, 0, f"stdout:\n{proc.stdout}\nstderr:\n{proc.stderr}")

            return [json.loads(line) for line in log_file.read_text().splitlines()]

    def test_run_migrations_omits_password_when_empty_and_keeps_when_set(self):
        rendered = render_template("templates/configmap-migrations.yaml")
        script = extract_script(rendered, "run-migrations.sh")
        self.assertEqual(script.count("--password="), 1)

        cases = (
            ("", "false", None, False),
            ("secret", "false", "--password=secret", False),
            ("-leading-dash", "false", "--password=-leading-dash", False),
            ("", "true", None, True),
        )
        stub_body = (
            'case "$*" in\n'
            '  *"SELECT count()"*) echo 0 ;;\n'
            'esac\n'
            'exit 0\n'
        )
        for password, secure, expected_flag, expect_secure in cases:
            with self.subTest(password=password, secure=secure):
                calls = self.run_with_stub(
                    script,
                    {
                        "CH_HOST": "ch",
                        "CH_PORT": "9000",
                        "CH_DATABASE": "bomhort",
                        "CH_USER": "default",
                        "CH_PASSWORD": password,
                        "CH_SECURE": secure,
                    },
                    stub_body,
                    replace_migrations=True,
                )
                self.assertEqual(len(calls), 5)
                for args in calls:
                    pw_args = [a for a in args if a.startswith("--password")]
                    if expected_flag is None:
                        self.assertEqual(pw_args, [], args)
                    else:
                        self.assertEqual(pw_args, [expected_flag], args)
                    if expect_secure:
                        self.assertIn("--secure", args)
                        self.assertIn("--config-file=/scripts/clickhouse-client.xml", args)

    def test_data_migration_omits_empty_passwords_for_both_clusters(self):
        rendered = render_template(
            "templates/job-data-migration.yaml",
            {"dataMigration": {"enabled": True}},
        )
        script = extract_script(rendered, "migrate-data.sh")
        self.assertEqual(script.count("--password="), 2)

        stub_body = (
            'case "$*" in\n'
            '  *"system.tables"*) echo 1 ;;\n'
            '  *"--database=seebom"*"SELECT count() FROM sboms"*) echo 1 ;;\n'
            '  *"SELECT count() FROM"*) echo 0 ;;\n'
            'esac\n'
            'exit 0\n'
        )
        for old_pw, new_pw, new_secure in (("", "", "false"), ("-old-pw", "-new-pw", "false"), ("", "-new-pw", "true")):
            with self.subTest(old_pw=old_pw, new_pw=new_pw, new_secure=new_secure):
                calls = self.run_with_stub(
                    script,
                    {
                        "OLD_CH_HOST": "old-ch",
                        "OLD_CH_PORT": "9000",
                        "OLD_CH_DATABASE": "seebom",
                        "OLD_CH_USER": "default",
                        "OLD_CH_PASSWORD": old_pw,
                        "NEW_CH_HOST": "new-ch",
                        "NEW_CH_PORT": "9000",
                        "NEW_CH_DATABASE": "bomhort",
                        "NEW_CH_USER": "default",
                        "NEW_CH_PASSWORD": new_pw,
                        "NEW_CH_SECURE": new_secure,
                    },
                    stub_body,
                )
                self.assertGreater(len(calls), 2)
                for args in calls:
                    is_old = "--host=old-ch" in args
                    expected = old_pw if is_old else new_pw
                    pw_args = [a for a in args if a.startswith("--password")]
                    if expected == "":
                        self.assertEqual(pw_args, [], args)
                    else:
                        self.assertEqual(pw_args, [f"--password={expected}"], args)
                    if not is_old and new_secure == "true":
                        self.assertIn("--secure", args)
                        self.assertIn("--config-file=/scripts/clickhouse-client.xml", args)
                    else:
                        self.assertNotIn("--secure", args)


if __name__ == "__main__":
    unittest.main()
