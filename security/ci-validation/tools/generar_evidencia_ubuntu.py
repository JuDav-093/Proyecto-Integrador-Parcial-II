"""Generate the three pending Ubuntu examples outside the DSS repository."""

import argparse
import hashlib
from importlib.metadata import version
import json
from pathlib import Path
import platform
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory


ROOT = Path(__file__).resolve().parents[3]
SECURITY = ROOT / "security"
FIXTURE_PROJECT = SECURITY / "ci-validation" / "fixtures" / "proyecto-microservicios"


def read_json(path):
    return json.loads(path.read_bytes())


def run(command, directory, *, check=True):
    return subprocess.run(command, cwd=directory, capture_output=True, text=True, check=check, timeout=90)


def commit(project, message):
    run(["git", "add", "."], project)
    run(["git", "-c", "user.name=VULNMINER fixture", "-c", "user.email=fixture@example.invalid",
         "-c", f"core.hooksPath={project.parent / 'empty-hooks'}", "commit", "-qm", message], project)
    return run(["git", "rev-parse", "HEAD"], project).stdout.strip()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, type=Path, help="Fresh directory outside DSS")
    output = parser.parse_args().output.resolve()
    if (sys.platform != "linux" or platform.machine() != "x86_64" or sys.version_info[:3] != (3, 12, 12)):
        raise SystemExit("Se requiere Ubuntu 24.04 x86_64 con CPython 3.12.12")
    os_release = platform.freedesktop_os_release()
    if os_release.get("ID") != "ubuntu" or os_release.get("VERSION_ID") != "24.04":
        raise SystemExit("La plataforma no coincide con el runner DSS")

    from jsonschema import Draft202012Validator
    from vulnminer.ml.inference import InferenceEngine

    manifest = read_json(SECURITY / "model-manifest.json")
    runtime = manifest["runtime"]
    expected = {name: value for name, value in runtime["dependencies"].items()
                if name not in runtime["windows_only_dependencies"]}
    installed = {name: version(name) for name in expected}
    if installed != expected or version("vulnminer") != manifest["software"]["version"]:
        raise SystemExit("La distribución o las dependencias no coinciden con el manifiesto")
    metadata = InferenceEngine().metadata
    if (metadata["version"] != manifest["model"]["version"]
            or metadata["artifact_sha256"] != manifest["model"]["artifacts_sha256"]):
        raise SystemExit("Los clasificadores cargados difieren del manifiesto")

    schema = Draft202012Validator(read_json(SECURITY / manifest["report"]["schema"]),
                                format_checker=Draft202012Validator.FORMAT_CHECKER)
    output.mkdir(parents=True, exist_ok=False)
    cases = []
    with TemporaryDirectory(prefix="vulnminer-dss-contract-") as directory:
        work = Path(directory)
        check = run([sys.executable, "-I", "-m", "pip", "check"], work)
        (output / "pip-check.log").write_text(check.stdout + check.stderr, encoding="utf-8")
        project = work / "fixture"
        project.mkdir()
        run(["git", "init", "-q"], project)
        docs = project / "README.md"
        docs.write_text("Initial docs\n", encoding="utf-8")
        initial = commit(project, "Initial documentation")
        docs.write_text("Updated docs\n", encoding="utf-8")
        docs_only = commit(project, "Documentation only")
        shutil.copytree(FIXTURE_PROJECT, project, dirs_exist_ok=True)
        findings = commit(project, "Add static analysis fixtures")
        (project / "parser-error.yml").write_text("invalid: [\n", encoding="utf-8")
        broken = commit(project, "Add malformed configuration")
        for code, base, head in ((0, initial, docs_only), (1, docs_only, findings), (2, findings, broken)):
            directory = work / f"exit-{code}"
            proc = run([sys.executable, "-I", "-B", "-m", "vulnminer.cli.main", "ci", str(project),
                        "--mode", "incremental", "--base-sha", base, "--head-sha", head,
                        "--policy", str(SECURITY / "security-policy.yml"), "--output", str(directory)],
                       work, check=False)
            if proc.returncode != code:
                raise SystemExit(f"Se esperaba salida {code}, se recibió {proc.returncode}: {proc.stderr}")
            payload = (directory / "analisis-ci.json").read_bytes()
            report = json.loads(payload)
            schema.validate(report)
            info = report["metadata"]
            if (report["result"]["exit_code"] != code or info["policy"]["sha256"] != manifest["policy"]["sha256"]
                    or info["head_sha"] != head or info["merge_base_sha"] != base or info["base_sha"] != base):
                raise SystemExit(f"Datos de ejecución incoherentes para salida {code}")
            (output / f"exit-{code}.json").write_bytes(payload)
            cases.append({"exit_code": code, "base_sha": base, "head_sha": head, "comparison_sha": base,
                          "mode": info["mode"], "repository": info["repository"], "pr_number": info["pr_number"],
                          "source_branch": info["source_branch"], "target_branch": info["target_branch"],
                          "actor": info["actor"], "run_id": info["run_id"], "summary": report["summary"],
                          "sha256": hashlib.sha256(payload).hexdigest()})
        git_version = run(["git", "--version"], work).stdout.strip()
    record = {"status": "passed", "python": platform.python_version(), "architecture": platform.machine(),
              "distribution": os_release["PRETTY_NAME"], "git": git_version, "dependencies": installed,
              "pip_check": "passed", "vulnminer_version": version("vulnminer"),
              "wheel_sha256": manifest["software"]["sha256"], "policy_sha256": manifest["policy"]["sha256"],
              "schema_version": manifest["report"]["schema_version"], "cases": cases}
    (output / "ubuntu.json").write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
    print(f"Ejemplos Ubuntu 0/1/2 disponibles en {output}")


if __name__ == "__main__":
    main()
