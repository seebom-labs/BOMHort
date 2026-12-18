import unittest

from stack_evidence import assess, go_modules, module_of, profile


class StackEvidenceTest(unittest.TestCase):
    def setUp(self):
        self.syft = {"artifacts": [
            {"type": "go-module", "name": "stdlib", "version": "go1.27.4", "locations": [{"path": "/bin/app"}], "metadata": {"mainModule": "example.com/app"}},
            {"type": "go-module", "name": "example.com/app", "version": "v1.0.0", "locations": [{"path": "/bin/app"}], "metadata": {"mainModule": "example.com/app"}},
            {"type": "go-module", "name": "golang.org/x/net", "version": "v0.63.0", "locations": [{"path": "/bin/app"}], "metadata": {"mainModule": "example.com/app"}},
            {"type": "go-module", "name": "github.com/aws/aws-sdk-go", "version": "v1.55.8", "locations": [{"path": "/bin/app"}], "metadata": {"mainModule": "example.com/app"}},
            {"type": "go-module", "name": "golang.org/x/net", "version": "v0.60.0", "locations": [{"path": "/bin/tool"}]},
        ]}
        self.modules, self.main = go_modules(self.syft, "/bin/app")
        stacks = [
            (["runtime.goexit", "net/http.(*conn).serve", "mime/multipart.(*Reader).ReadForm", "do_syscall_64_[k]"], 40),
            (["runtime.goexit", "main.main", "example.com/app/server.Run.func1"], 50),
            (["runtime.goexit", "golang.org/x/net/trace.(*eventLog).Printf"], 10),
        ]
        self.data = profile(stacks, self.modules, self.main)
        self.osv = {
            "GO-1": {"affected": [{"package": {"name": "stdlib"}, "ecosystem_specific": {"imports": [{"path": "mime/multipart", "symbols": ["Reader.ReadForm"]}]}}]},
            "GO-2": {"affected": [{"package": {"name": "golang.org/x/net"}, "ecosystem_specific": {"imports": [{"path": "golang.org/x/net/idna", "symbols": ["ToASCII"]}]}}]},
            "GO-3": {"affected": [{"package": {"name": "github.com/aws/aws-sdk-go"}, "ecosystem_specific": {"imports": [{"path": "github.com/aws/aws-sdk-go/service/s3/s3crypto"}]}}]},
            "GO-4": {"affected": [{"package": {"name": "stdlib"}, "ecosystem_specific": {"imports": [{"path": "net/http", "symbols": ["Transport.RoundTrip"]}]}}]},
        }

    def grade(self, findings):
        return {r["vulnerability"]: r["level"] for r in assess(findings, self.modules, self.data, self.osv.get)}

    def test_only_modules_of_the_binary_are_counted(self):
        self.assertEqual(self.modules["golang.org/x/net"], "v0.63.0")
        self.assertEqual(self.main, "example.com/app")

    def test_frames_map_to_their_module(self):
        self.assertEqual(module_of("main", self.modules, self.main), "example.com/app")
        self.assertEqual(module_of("net/http", self.modules, self.main), "stdlib")
        self.assertEqual(module_of("vendor/golang.org/x/net/idna", self.modules, self.main), "stdlib")
        self.assertEqual(module_of("golang.org/x/net/trace", self.modules, self.main), "golang.org/x/net")

    def test_findings_are_graded_by_what_ran(self):
        levels = self.grade([
            {"vuln_id": "GO-1", "purl": "pkg:golang/stdlib@go1.27.4"},
            {"vuln_id": "GO-2", "purl": "pkg:golang/golang.org/x/net@v0.63.0"},
            {"vuln_id": "GO-3", "purl": "pkg:golang/github.com/aws/aws-sdk-go@v1.55.8"},
            {"vuln_id": "GO-4", "purl": "pkg:golang/stdlib@go1.27.4"},
        ])
        self.assertEqual(levels, {"GO-1": "function", "GO-2": "module", "GO-3": "not-seen", "GO-4": "package"})

    def test_purl_versions_match_the_sbom_spelling(self):
        levels = self.grade([{"vuln_id": "GO-1", "purl": "pkg:golang/stdlib@1.27.4"}])
        self.assertEqual(levels, {"GO-1": "function"})
        self.modules["example.com/app"] = "v0.0.0-20261211081718-09044a3c117f+dirty"
        rows = assess([{"vuln_id": "GO-9", "purl": "pkg:golang/example.com/app@v0.0.0-20261211081718-09044a3c117f%2Bdirty"}], self.modules, self.data, lambda _: None)
        self.assertEqual(rows[0]["level"], "module")

    def test_a_finding_on_another_binary_is_skipped(self):
        self.assertEqual(self.grade([{"vuln_id": "GO-2", "purl": "pkg:golang/golang.org/x/net@v0.60.0"}]), {})

    def test_without_the_database_the_module_decides(self):
        rows = assess([{"vuln_id": "GO-3", "purl": "pkg:golang/github.com/aws/aws-sdk-go@v1.55.8"}], self.modules, self.data, lambda _: None)
        self.assertEqual(rows[0]["level"], "not-seen")


if __name__ == "__main__":
    unittest.main()
