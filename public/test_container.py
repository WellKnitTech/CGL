"""container_image (I7): OCI/Docker tar inventory, queued.

Synthetic tars built in-test; demo user cbravo only. List-only: layers
are never extracted or read. Stdlib mill only.
"""
import csv
import importlib.util
import io
import json
import tarfile
import tempfile
import unittest
from pathlib import Path

spec = importlib.util.spec_from_file_location("mill", Path(__file__).with_name("ftp_5_0.py"))
assert spec is not None and spec.loader is not None
mill = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mill)

LAYER_A = "a" * 64
LAYER_B = "b" * 64
CONFIG = {
    "created": "2026-12-24T00:00:00Z",
    "config": {"Labels": {"maintainer": "cbravo", "app": "demo"}},
}


def add_tar(tar, name, data: bytes):
    info = tarfile.TarInfo(name)
    info.size = len(data)
    tar.addfile(info, io.BytesIO(data))


def make_docker_tar(path, mode="w", layers=None, manifest=True):
    layers = layers if layers is not None else [LAYER_A, LAYER_B]
    with tarfile.open(path, mode) as tar:
        add_tar(tar, "config.json", json.dumps(CONFIG).encode())
        if manifest:
            add_tar(tar, "manifest.json", json.dumps([{
                "Config": "config.json", "RepoTags": ["demo:latest"],
                "Layers": [f"{h}/layer.tar" for h in layers],
            }]).encode())
        for h in layers:
            add_tar(tar, f"{h}/layer.tar", b"fake-layer-bytes-" + h[:8].encode())
    return path


def make_oci_tar(path, mode="w", with_manifest_blob=True):
    manifest_digest = "c" * 64
    config_digest = "d" * 64
    with tarfile.open(path, mode) as tar:
        add_tar(tar, "oci-layout", b'{"imageLayoutVersion": "1.0.0"}')
        add_tar(tar, "index.json", json.dumps({
            "schemaVersion": 2,
            "manifests": [{"mediaType": "application/vnd.oci.image.manifest.v1+json",
                           "digest": f"sha256:{manifest_digest}",
                           "platform": {"os": "linux", "architecture": "amd64"}}],
        }).encode())
        if with_manifest_blob:
            add_tar(tar, f"blobs/sha256/{manifest_digest}", json.dumps({
                "schemaVersion": 2,
                "config": {"digest": f"sha256:{config_digest}", "size": 10},
                "layers": [{"digest": f"sha256:{LAYER_A}", "mediaType": "application/vnd.oci.image.layer.v1.tar",
                            "size": 111},
                           {"digest": f"sha256:{LAYER_A}", "mediaType": "application/vnd.oci.image.layer.v1.tar",
                            "size": 111}],
            }).encode())
        add_tar(tar, f"blobs/sha256/{config_digest}",
                json.dumps(CONFIG).encode())
    return path


class ContainerDetect(unittest.TestCase):
    def test_docker_tar_detected(self):
        with tempfile.TemporaryDirectory() as d:
            p = make_docker_tar(Path(d) / "demo.tar")
            self.assertEqual(mill.classify_loose_file(p), ("container_image", []))

    def test_gzip_tar_detected(self):
        with tempfile.TemporaryDirectory() as d:
            p = make_docker_tar(Path(d) / "demo.tar.gz", mode="w:gz")
            self.assertEqual(mill.classify_loose_file(p), ("container_image", []))

    def test_oci_tar_detected_without_manifest_json(self):
        with tempfile.TemporaryDirectory() as d:
            p = make_oci_tar(Path(d) / "oci.tar")
            self.assertEqual(mill.classify_loose_file(p), ("container_image", []))

    def test_manifest_absent_is_not_container(self):
        with tempfile.TemporaryDirectory() as d:
            p = make_docker_tar(Path(d) / "bare.tar", manifest=False)
            self.assertIsNone(mill.classify_loose_file(p)[0])

    def test_plain_tar_is_not_container(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "plain.tar"
            with tarfile.open(p, "w") as tar:
                add_tar(tar, "readme.txt", b"hello")
            self.assertIsNone(mill.classify_loose_file(p)[0])

    def test_plan_queues_only_container_inventory(self):
        plan = mill.plan_stages("container_image")
        self.assertEqual(plan["container_inventory"], "queued")
        for stage in ("hayabusa", "recmd", "json_csv", "ez_tools", "linux_common"):
            self.assertEqual(plan[stage], "skip", stage)


class ContainerInventory(unittest.TestCase):
    def test_docker_rows_repo_tag_labels_layer_sizes(self):
        with tempfile.TemporaryDirectory() as d:
            p = make_docker_tar(Path(d) / "demo.tar")
            rows, flags = mill.container_inventory(p, "demo", "deadbeef")
            self.assertEqual(flags, [])
            self.assertEqual(len(rows), 2)
            self.assertEqual(rows[0]["layout"], "docker")
            self.assertEqual(rows[0]["repo_tag"], "demo:latest")
            self.assertEqual(rows[0]["layer_digest"], LAYER_A)
            self.assertEqual(rows[0]["layer_size"], len(b"fake-layer-bytes-" + LAYER_A[:8].encode()))
            self.assertEqual(rows[0]["created_utc"], "2026-12-24T00:00:00Z")
            self.assertIn('"maintainer": "cbravo"', rows[0]["labels"])
            self.assertEqual(rows[0]["sha256"], "deadbeef")

    def test_gzip_inventory(self):
        with tempfile.TemporaryDirectory() as d:
            p = make_docker_tar(Path(d) / "demo.tar.gz", mode="w:gz")
            rows, _ = mill.container_inventory(p, "demo", "")
            self.assertEqual(len(rows), 2)

    def test_duplicate_layers_flagged(self):
        with tempfile.TemporaryDirectory() as d:
            p = make_docker_tar(Path(d) / "dup.tar", layers=[LAYER_A, LAYER_A])
            rows, _ = mill.container_inventory(p, "dup", "")
            self.assertEqual(rows[0]["flags"], "")
            self.assertIn("duplicate_layer", rows[1]["flags"])

    def test_oci_rows_and_duplicate_blob_layer(self):
        with tempfile.TemporaryDirectory() as d:
            p = make_oci_tar(Path(d) / "oci.tar")
            rows, flags = mill.container_inventory(p, "oci", "")
            self.assertEqual(flags, [])
            self.assertEqual(len(rows), 2)
            self.assertEqual(rows[0]["layout"], "oci")
            self.assertEqual(rows[0]["platform_arch"], "amd64")
            self.assertEqual(rows[0]["layer_size"], 111)
            self.assertIn("duplicate_layer", rows[1]["flags"])

    def test_oci_missing_manifest_blob_flagged(self):
        with tempfile.TemporaryDirectory() as d:
            p = make_oci_tar(Path(d) / "oci.tar", with_manifest_blob=False)
            rows, flags = mill.container_inventory(p, "oci", "")
            self.assertIn("missing_manifest_blob", flags)
            self.assertEqual(len(rows), 1)

    def test_process_one_loose_tar_queues_without_extraction(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            src = root / "src"; src.mkdir()
            p = make_docker_tar(src / "demo.tar")
            unzip, out = root / "unzip", root / "out"
            report = mill.process_one(p, unzip, out)
            self.assertEqual(report["status"], "queued")
            self.assertEqual(report["kind"], "container_image")
            self.assertEqual(report["plan"]["container_inventory"], "queued")
            self.assertEqual(report["container_rows"], 2)
            self.assertFalse((unzip / "demo").exists(), "tar must not be extracted")
            csv_path = out / "demo" / "container_inventory.csv"
            self.assertTrue(csv_path.is_file())
            with csv_path.open(newline="") as f:
                rows = list(csv.DictReader(f))
            self.assertEqual(len(rows), 2)
            self.assertEqual(rows[0]["repo_tag"], "demo:latest")


    def test_linux_worker_process_container(self):
        spec_l = importlib.util.spec_from_file_location(
            "ftp_linux", Path(__file__).with_name("ftp_linux.py"))
        linux = importlib.util.module_from_spec(spec_l)
        spec_l.loader.exec_module(linux)
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            src = root / "src"; src.mkdir()
            p = make_docker_tar(src / "demo.tar")
            out = root / "out"
            report = {"collection": "demo", "kind": "container_image",
                      "archive": "demo.tar", "source": str(p),
                      "plan": {"container_inventory": "queued"}}
            marker = linux.process_container(report, src, out)
            self.assertEqual(marker["status"], "ok")
            self.assertEqual(marker["stages"]["container_inventory"], "success")
            self.assertTrue((out / "demo" / "container_inventory.csv").is_file())
            self.assertTrue((out / "demo.linux.COMPLETE").is_file())


if __name__ == "__main__":
    unittest.main()
