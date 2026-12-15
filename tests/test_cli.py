import json
import logging
import os
import tomllib
from pathlib import Path
from unittest.mock import patch

import pytest
from click.testing import CliRunner

from fath_cuan import __version__
from fath_cuan.cli import _build_jira_client, main
from tests.conftest import SAMPLE_INPUT_DATA


def test_cli_version() -> None:
    metadata = tomllib.loads((Path(__file__).resolve().parents[1] / "pyproject.toml").read_text())
    assert __version__ == metadata["project"]["version"]
    runner = CliRunner()
    result = runner.invoke(main, ["--version"])
    assert result.exit_code == 0
    assert __version__ in result.output


@patch("fath_cuan.converters.osv._fetch_nvd", return_value=None)
@patch("fath_cuan.converters.osv._fetch_upstream_osv", return_value=None)
def test_cli_process_osv_to_stdout(mock_osv: object, mock_nvd: object) -> None:
    runner = CliRunner()
    result = runner.invoke(
        main,
        ["process", "--stdout", "--format", "osv", "-"],
        input=json.dumps(SAMPLE_INPUT_DATA),
    )
    assert result.exit_code == 0
    data = json.loads(result.output)
    assert data["schema_version"] == "1.9.2"
    assert data["id"] == "x_RHLW-CVE-2024-25710-1.0.0"


def _pedigree_sbom_file(tmp_path: Path) -> Path:
    """A PNC-shaped SBOM for SAMPLE_INPUT_DATA's build whose pedigree names base 1.0."""
    sbom = {
        "bomFormat": "CycloneDX",
        "components": [
            {
                "group": "org.example",
                "name": "artifact",
                "version": "1.0.0.rhlw-00001",
                "pedigree": {
                    "ancestors": [{"group": "org.example", "name": "artifact", "version": "1.0"}]
                },
            }
        ],
    }
    sbom_file = tmp_path / "artifact-1.0.0.rhlw-00001.bom.json"
    sbom_file.write_text(json.dumps(sbom))
    return sbom_file


@patch("fath_cuan.converters.osv._fetch_nvd", return_value=None)
@patch("fath_cuan.converters.osv._fetch_upstream_osv", return_value=None)
def test_cli_process_upstream_sbom_sets_base(
    mock_osv: object, mock_nvd: object, tmp_path: Path
) -> None:
    """--upstream-sbom: the base comes from the SBOM pedigree (LWLP-5842)."""
    sbom_file = _pedigree_sbom_file(tmp_path)
    runner = CliRunner()
    result = runner.invoke(
        main,
        [
            "process",
            "--output-dir",
            str(tmp_path),
            "--format",
            "osv",
            "--upstream-sbom",
            str(sbom_file),
            "-",
        ],
        input=json.dumps(SAMPLE_INPUT_DATA),
    )
    assert result.exit_code == 0, result.output
    assert "Upstream base from the SBOM pedigree: 1.0" in result.stderr
    assert (tmp_path / "x_RHLW-CVE-2024-25710-1.0.json").exists()


@patch("fath_cuan.converters.osv._fetch_nvd", return_value=None)
@patch("fath_cuan.converters.osv._fetch_upstream_osv", return_value=None)
def test_cli_process_upstream_sbom_keeps_stdout_json(
    mock_osv: object, mock_nvd: object, tmp_path: Path
) -> None:
    """With --stdout, the base message goes to stderr and stdout stays a JSON document."""
    sbom_file = _pedigree_sbom_file(tmp_path)
    runner = CliRunner()
    result = runner.invoke(
        main,
        ["process", "--stdout", "--format", "osv", "--upstream-sbom", str(sbom_file), "-"],
        input=json.dumps(SAMPLE_INPUT_DATA),
    )
    assert result.exit_code == 0, result.output
    assert json.loads(result.stdout)["id"] == "x_RHLW-CVE-2024-25710-1.0"
    assert "Upstream base from the SBOM pedigree: 1.0" in result.stderr


@patch("fath_cuan.converters.osv._fetch_nvd", return_value=None)
@patch("fath_cuan.converters.osv._fetch_upstream_osv", return_value=None)
def test_cli_process_osv_to_file(mock_osv: object, mock_nvd: object, tmp_path: Path) -> None:
    runner = CliRunner()
    result = runner.invoke(
        main,
        ["process", "--output-dir", str(tmp_path), "--format", "osv", "-"],
        input=json.dumps(SAMPLE_INPUT_DATA),
    )
    assert result.exit_code == 0
    output_file = tmp_path / "x_RHLW-CVE-2024-25710-1.0.0.json"
    assert output_file.exists()
    data = json.loads(output_file.read_text())
    assert data["id"] == "x_RHLW-CVE-2024-25710-1.0.0"


@patch("fath_cuan.converters.osv._fetch_nvd", return_value=None)
@patch("fath_cuan.converters.osv._fetch_upstream_osv", return_value=None)
def test_cli_process_from_file(
    mock_osv: object, mock_nvd: object, sample_json_file: Path, tmp_path: Path
) -> None:
    runner = CliRunner()
    result = runner.invoke(
        main,
        ["process", "--output-dir", str(tmp_path), "--format", "osv", str(sample_json_file)],
    )
    assert result.exit_code == 0


@patch("fath_cuan.converters.osv._fetch_nvd", return_value=None)
@patch("fath_cuan.converters.osv._fetch_upstream_osv", return_value=None)
def test_cli_process_from_stdin(mock_osv: object, mock_nvd: object) -> None:
    runner = CliRunner()
    result = runner.invoke(
        main,
        ["process", "--stdout", "--format", "osv", "-"],
        input=json.dumps(SAMPLE_INPUT_DATA),
    )
    assert result.exit_code == 0


PYPI_BUILD_INDEX = {
    "buildId": "pipeline-1",
    "ecosystem": "pypi",
    "version": {"upstream": "7.6.12", "full": "7.6.12+rhlw.1", "b": 1, "n": 0},
    "purls": ["pkg:pypi/coverage@7.6.12%2Brhlw.1"],
    "vulns": ["CVE-2024-25710"],
    "created": "2026-07-15T14:02:27+00:00",
}


@patch("fath_cuan.converters.osv._fetch_nvd", return_value=None)
@patch("fath_cuan.converters.osv._fetch_upstream_osv", return_value=None)
def test_cli_process_pypi_build_index_to_stdout(mock_osv: object, mock_nvd: object) -> None:
    runner = CliRunner()
    result = runner.invoke(
        main,
        ["process", "--stdout", "--format", "osv", "-"],
        input=json.dumps(PYPI_BUILD_INDEX),
    )
    assert result.exit_code == 0
    data = json.loads(result.output)
    assert data["id"] == "x_RHLW-CVE-2024-25710-7.6.12"
    assert data["affected"][0]["package"]["ecosystem"] == "PyPI"
    assert data["affected"][0]["package"]["purl"] == "pkg:pypi/coverage@7.6.12%2Brhlw.1"


_NO_ENRICHMENT = {
    "osidb_meta": None,
    "upstream": None,
    "nvd": None,
}


@patch(
    "fath_cuan.converters.vex._prefetch_enrichment",
    return_value=_NO_ENRICHMENT,
)
@patch("fath_cuan.converters.osv._fetch_nvd", return_value=None)
@patch(
    "fath_cuan.converters.osv._fetch_upstream_osv",
    return_value=None,
)
def test_cli_process_all_generates_osv_and_vex(
    mock_osv: object,
    mock_nvd: object,
    mock_vex: object,
    tmp_path: Path,
) -> None:
    runner = CliRunner()
    result = runner.invoke(
        main,
        ["process", "--output-dir", str(tmp_path), "-"],
        input=json.dumps(SAMPLE_INPUT_DATA),
    )
    assert result.exit_code == 0, result.output
    assert (tmp_path / "x_RHLW-CVE-2024-25710-1.0.0.json").exists()


@patch(
    "fath_cuan.converters.vex._prefetch_enrichment",
    return_value=_NO_ENRICHMENT,
)
@patch("fath_cuan.converters.osv._fetch_nvd", return_value=None)
@patch(
    "fath_cuan.converters.osv._fetch_upstream_osv",
    return_value=None,
)
def test_cli_process_format_vex_succeeds(
    mock_osv: object,
    mock_nvd: object,
    mock_vex: object,
) -> None:
    runner = CliRunner()
    result = runner.invoke(
        main,
        ["process", "--format", "vex", "--stdout", "-"],
        input=json.dumps(SAMPLE_INPUT_DATA),
    )
    assert result.exit_code == 0, result.output
    assert "CycloneDX" in result.output


def test_cli_help() -> None:
    runner = CliRunner()
    result = runner.invoke(main, ["process", "--help"])
    assert result.exit_code == 0
    assert "--output-dir" in result.output
    assert "--stdout" in result.output
    assert "--format" in result.output


class TestIndexCreate:
    def test_pypi_to_stdout(self) -> None:
        runner = CliRunner()
        result = runner.invoke(
            main,
            [
                "index",
                "create",
                "--purl",
                "pkg:pypi/HuggingFace_Hub@7.6.12",
                "--version-upstream",
                "7.6.12",
                "--version-local",
                "7.6.12+rhlw.1",
                "--b",
                "1",
                "--vuln",
                "CVE-2024-1234",
            ],
        )
        assert result.exit_code == 0
        data = json.loads(result.output)
        assert data["ecosystem"] == "pypi"
        assert data["purls"] == ["pkg:pypi/huggingface-hub@7.6.12%2Brhlw.1"]
        assert data["version"] == {"upstream": "7.6.12", "full": "7.6.12+rhlw.1", "b": 1, "n": 0}
        assert data["vulns"] == ["CVE-2024-1234"]

    def test_to_file(self, tmp_path: Path) -> None:
        out = tmp_path / "build-index.json"
        runner = CliRunner()
        result = runner.invoke(
            main,
            [
                "index",
                "create",
                "--gav",
                "org.example:artifact:1.0.0",
                "--version-local",
                "1.0.0.rhlw-00001",
                "--output",
                str(out),
            ],
        )
        assert result.exit_code == 0
        data = json.loads(out.read_text())
        assert data["purls"] == ["pkg:maven/org.example/artifact@1.0.0.rhlw-00001"]
        assert data["vulns"] == []

    def test_output_creates_missing_parent_dirs(self, tmp_path: Path) -> None:
        out = tmp_path / "nested" / "sub" / "build-index.json"
        runner = CliRunner()
        result = runner.invoke(
            main,
            [
                "index",
                "create",
                "--gav",
                "org.example:artifact:1.0.0",
                "--version-local",
                "1.0.0.rhlw-00001",
                "--output",
                str(out),
            ],
        )
        assert result.exit_code == 0, result.output
        assert out.exists()
        assert json.loads(out.read_text())["purls"] == [
            "pkg:maven/org.example/artifact@1.0.0.rhlw-00001"
        ]

    def test_both_purl_and_gav_errors(self) -> None:
        runner = CliRunner()
        result = runner.invoke(
            main,
            [
                "index",
                "create",
                "--purl",
                "pkg:pypi/coverage@7.6.12",
                "--gav",
                "org.example:artifact:1.0.0",
                "--version-local",
                "7.6.12+rhlw.1",
            ],
        )
        assert result.exit_code != 0
        assert "exactly one of" in result.output

    def test_require_vuln_fails_when_empty(self) -> None:
        runner = CliRunner()
        result = runner.invoke(
            main,
            [
                "index",
                "create",
                "--purl",
                "pkg:pypi/coverage@7.6.12",
                "--version-local",
                "7.6.12+rhlw.1",
                "--require-vuln",
            ],
        )
        assert result.exit_code != 0
        assert "no vulnerability IDs resolved" in result.output

    def test_help(self) -> None:
        runner = CliRunner()
        result = runner.invoke(main, ["index", "create", "--help"])
        assert result.exit_code == 0
        assert "--version-local" in result.output
        assert "--purl" in result.output
        assert "--require-vuln" in result.output
        assert "--produced-purl" in result.output
        assert "--extra-purl" in result.output
        assert "OSV attribution" in result.output
        assert "never drives OSV" in result.output

    def test_produced_and_extra_purls(self) -> None:
        runner = CliRunner()
        result = runner.invoke(
            main,
            [
                "index",
                "create",
                "--purl",
                "pkg:pypi/litellm@1.0.0",
                "--version-upstream",
                "1.0.0",
                "--version-local",
                "1.0.0+rhlw.1",
                "--produced-purl",
                "pkg:pypi/litellm-extra@1.0.0%2Brhlw.1",
                "--extra-purl",
                "pkg:pypi/fastuuid@1.0.0",
            ],
        )
        assert result.exit_code == 0, result.output
        data = json.loads(result.output)
        assert data["purls"] == [
            "pkg:pypi/litellm@1.0.0%2Brhlw.1",
            "pkg:pypi/litellm-extra@1.0.0%2Brhlw.1",
        ]
        assert data["extraPurls"] == ["pkg:pypi/fastuuid@1.0.0"]

    def test_disjointness_error(self) -> None:
        runner = CliRunner()
        result = runner.invoke(
            main,
            [
                "index",
                "create",
                "--purl",
                "pkg:pypi/coverage@7.6.12",
                "--version-local",
                "7.6.12+rhlw.1",
                "--extra-purl",
                "pkg:pypi/coverage@7.6.12%2Brhlw.1",
            ],
        )
        assert result.exit_code != 0
        assert "extraPurls must be disjoint from purls" in result.output
        assert "pkg:pypi/coverage@7.6.12%2Brhlw.1" in result.output

    def test_ecosystem_mismatch_error(self) -> None:
        runner = CliRunner()
        result = runner.invoke(
            main,
            [
                "index",
                "create",
                "--purl",
                "pkg:pypi/coverage@7.6.12",
                "--version-local",
                "7.6.12+rhlw.1",
                "--produced-purl",
                "pkg:maven/org.example/mod@1.0",
            ],
        )
        assert result.exit_code != 0
        assert "does not match" in result.output


class TestIndexMigrate:
    def test_from_stdin_to_stdout(self) -> None:
        runner = CliRunner()
        result = runner.invoke(
            main,
            ["index", "migrate", "--source-legacy-index", "-"],
            input=json.dumps(SAMPLE_INPUT_DATA),
        )
        assert result.exit_code == 0
        data = json.loads(result.output)
        assert data["ecosystem"] == "maven"
        assert data["purls"] == ["pkg:maven/org.example/artifact@1.0.0.rhlw-00001"]
        assert data["vulns"] == ["CVE-2024-25710"]

    def test_to_file(self, tmp_path: Path) -> None:
        src = tmp_path / "gav-index.json"
        src.write_text(json.dumps(SAMPLE_INPUT_DATA))
        out = tmp_path / "build-index.json"
        runner = CliRunner()
        result = runner.invoke(
            main,
            ["index", "migrate", "--source-legacy-index", str(src), "--output", str(out)],
        )
        assert result.exit_code == 0
        data = json.loads(out.read_text())
        assert data["purls"][0] == "pkg:maven/org.example/artifact@1.0.0.rhlw-00001"

    def test_rejects_non_gav_index(self) -> None:
        # a build-index (no primaryGav) fed to migrate -> clean error, no pydantic dump
        runner = CliRunner()
        bi = {
            "ecosystem": "maven",
            "version": {"upstream": "1.0.0"},
            "purls": ["pkg:maven/g/a@1.0.0"],
        }
        result = runner.invoke(
            main, ["index", "migrate", "--source-legacy-index", "-"], input=json.dumps(bi)
        )
        assert result.exit_code != 0
        assert "not a legacy PNC gav-index" in result.output

    def test_migrate_attach_to(self) -> None:
        # (25) index migrate can attach the migrated build-index to a registry
        from tests.test_oci import FakeRegistry

        reg = FakeRegistry()
        runner = CliRunner()
        with patch("fath_cuan.cli._build_registry", return_value=reg):
            result = runner.invoke(
                main,
                [
                    "index",
                    "migrate",
                    "--source-legacy-index",
                    "-",
                    "--attach-to",
                    "quay.io/example/img:tag",
                ],
                input=json.dumps(SAMPLE_INPUT_DATA),
            )
        assert result.exit_code == 0, result.output
        assert reg.push_count == 1
        assert '"ecosystem": "maven"' in result.output

    def test_invalid_gav_errors(self) -> None:
        bad = {**SAMPLE_INPUT_DATA, "primaryGav": "notagav"}
        runner = CliRunner()
        result = runner.invoke(
            main,
            ["index", "migrate", "--source-legacy-index", "-"],
            input=json.dumps(bad),
        )
        assert result.exit_code != 0
        assert "Invalid GAV" in result.output


class TestIndexCreateAttach:
    def test_attach_pushes(self) -> None:
        from tests.test_oci import FakeRegistry

        reg = FakeRegistry()
        runner = CliRunner()
        with patch("fath_cuan.cli._build_registry", return_value=reg):
            result = runner.invoke(
                main,
                [
                    "index",
                    "create",
                    "--purl",
                    "pkg:pypi/coverage@7.6.12",
                    "--version-local",
                    "7.6.12+rhlw.1",
                    "--vuln",
                    "CVE-2099-1",
                    "--attach-to",
                    "quay.io/example/img:tag",
                ],
            )
        assert result.exit_code == 0, result.output
        assert reg.push_count == 1
        assert "Attached build-index" in result.output

    def test_attach_deduplicates_on_second_run(self) -> None:
        from tests.test_oci import FakeRegistry

        reg = FakeRegistry()
        runner = CliRunner()
        args = [
            "index",
            "create",
            "--purl",
            "pkg:pypi/coverage@7.6.12",
            "--version-local",
            "7.6.12+rhlw.1",
            "--vuln",
            "CVE-2099-1",
            "--attach-to",
            "quay.io/example/img:tag",
        ]
        with patch("fath_cuan.cli._build_registry", return_value=reg):
            first = runner.invoke(main, args)
            second = runner.invoke(main, args)
        assert first.exit_code == 0
        assert second.exit_code == 0
        assert reg.push_count == 1
        assert "deduplicated" in second.output

    def test_attach_still_emits_document(self) -> None:
        # (24) --attach-to must NOT suppress the emitted build-index (default --output -)
        from tests.test_oci import FakeRegistry

        reg = FakeRegistry()
        runner = CliRunner()
        with patch("fath_cuan.cli._build_registry", return_value=reg):
            result = runner.invoke(
                main,
                [
                    "index",
                    "create",
                    "--purl",
                    "pkg:pypi/coverage@7.6.12",
                    "--version-local",
                    "7.6.12+rhlw.1",
                    "--vuln",
                    "CVE-2099-1",
                    "--attach-to",
                    "quay.io/example/img:tag",
                ],
            )
        assert result.exit_code == 0, result.output
        assert '"primaryPurl"' in result.output  # doc still emitted
        assert "Attached build-index" in result.output
        assert reg.push_count == 1

    def test_attach_conflict_fails(self) -> None:
        from tests.test_oci import FakeRegistry

        reg = FakeRegistry(
            {("quay.io/example/img:tag", "application/vnd.lightwell.build-index.v1+json"): [b"{}"]}
        )
        runner = CliRunner()
        with patch("fath_cuan.cli._build_registry", return_value=reg):
            result = runner.invoke(
                main,
                [
                    "index",
                    "create",
                    "--purl",
                    "pkg:pypi/coverage@7.6.12",
                    "--version-local",
                    "7.6.12+rhlw.1",
                    "--vuln",
                    "CVE-2099-1",
                    "--attach-to",
                    "quay.io/example/img:tag",
                ],
            )
        assert result.exit_code != 0
        assert "divergent" in result.output


class TestRefresh:
    def _seed(self, build_index: dict) -> "object":
        from tests.test_oci import FakeRegistry

        return FakeRegistry(
            {
                ("quay.io/example/img:tag", "application/vnd.lightwell.build-index.v1+json"): [
                    json.dumps(build_index).encode()
                ]
            }
        )

    @patch("fath_cuan.converters.osv._fetch_nvd", return_value=None)
    @patch("fath_cuan.converters.osv._fetch_upstream_osv", return_value=None)
    def test_refresh_generates_osv(self, mock_osv: object, mock_nvd: object) -> None:
        reg = self._seed(
            {
                "ecosystem": "maven",
                "version": {"upstream": "1.0.0", "full": "1.0.0.rhlw-00001"},
                "primaryPurl": "pkg:maven/org.example/artifact@1.0.0.rhlw-00001",
                "purls": ["pkg:maven/org.example/artifact@1.0.0.rhlw-00001"],
                "vulns": ["CVE-2024-25710"],
                "created": "2026-07-15T14:02:27+00:00",
            }
        )
        runner = CliRunner()
        with patch("fath_cuan.cli._build_registry", return_value=reg):
            result = runner.invoke(main, ["refresh", "quay.io/example/img:tag", "--stdout"])
        assert result.exit_code == 0, result.output
        data = json.loads(result.output)
        assert data["id"] == "x_RHLW-CVE-2024-25710-1.0.0"
        assert data["affected"][0]["package"]["purl"] == (
            "pkg:maven/org.example/artifact@1.0.0.rhlw-00001"
        )

    def test_refresh_no_referrer_fails(self) -> None:
        from tests.test_oci import FakeRegistry

        runner = CliRunner()
        with patch("fath_cuan.cli._build_registry", return_value=FakeRegistry()):
            result = runner.invoke(main, ["refresh", "quay.io/example/img:tag", "--stdout"])
        assert result.exit_code != 0
        assert "no build-index referrer" in result.output


class TestBuildJiraClient:
    def test_returns_none_without_token(self) -> None:
        env = {k: v for k, v in os.environ.items() if k != "JIRA_TOKEN"}
        with patch.dict(os.environ, env, clear=True):
            assert _build_jira_client() is None

    def test_returns_client_with_token(self) -> None:
        with patch.dict(os.environ, {"JIRA_TOKEN": "secret"}, clear=True):
            client = _build_jira_client()
            assert client is not None
            assert client.server == "https://redhat.atlassian.net"

    def test_uses_email_from_env(self) -> None:
        env = {"JIRA_TOKEN": "secret", "JIRA_EMAIL": "user@example.com"}
        with patch.dict(os.environ, env, clear=True):
            client = _build_jira_client()
            assert client is not None
            assert client._email == "user@example.com"

    def test_uses_server_from_env(self) -> None:
        env = {"JIRA_TOKEN": "secret", "JIRA_SERVER": "https://custom.atlassian.net/"}
        with patch.dict(os.environ, env, clear=True):
            client = _build_jira_client()
            assert client is not None
            assert client.server == "https://custom.atlassian.net"

    def test_empty_token_returns_none(self) -> None:
        with patch.dict(os.environ, {"JIRA_TOKEN": ""}, clear=True):
            assert _build_jira_client() is None


class TestJiraFlag:
    @patch("fath_cuan.converters.osv._fetch_nvd", return_value=None)
    @patch("fath_cuan.converters.osv._fetch_upstream_osv", return_value=None)
    def test_jira_not_called_without_flag(self, mock_osv: object, mock_nvd: object) -> None:
        runner = CliRunner()
        with (
            patch.dict(os.environ, {"JIRA_TOKEN": "secret"}, clear=True),
            patch("fath_cuan.cli._build_jira_client") as mock_build,
        ):
            result = runner.invoke(
                main,
                ["process", "--stdout", "--format", "osv", "-"],
                input=json.dumps(SAMPLE_INPUT_DATA),
            )
            mock_build.assert_not_called()
        assert result.exit_code == 0

    @patch("fath_cuan.converters.osv._fetch_nvd", return_value=None)
    @patch("fath_cuan.converters.osv._fetch_upstream_osv", return_value=None)
    def test_jira_enabled_with_flag(self, mock_osv: object, mock_nvd: object) -> None:
        runner = CliRunner()
        with patch.dict(os.environ, {"JIRA_TOKEN": "secret"}, clear=True):
            result = runner.invoke(
                main,
                ["process", "--jira", "--stdout", "--format", "osv", "-"],
                input=json.dumps(SAMPLE_INPUT_DATA),
            )
        assert result.exit_code == 0
        # stderr: with --stdout, stdout carries only the OSV JSON.
        assert "JIRA enrichment enabled" in result.stderr
        assert json.loads(result.stdout)["id"] == "x_RHLW-CVE-2024-25710-1.0.0"

    @patch("fath_cuan.converters.osv._fetch_nvd", return_value=None)
    @patch("fath_cuan.converters.osv._fetch_upstream_osv", return_value=None)
    @patch("fath_cuan.cli._build_jira_client", return_value=None)
    def test_jira_warns_without_token(
        self, mock_build: object, mock_osv: object, mock_nvd: object
    ) -> None:
        runner = CliRunner()
        result = runner.invoke(
            main,
            ["process", "--jira", "--stdout", "--format", "osv", "-"],
            input=json.dumps(SAMPLE_INPUT_DATA),
        )
        assert result.exit_code == 0
        mock_build.assert_called_once()


class _AvailableOsidb:
    """An OSIDB client that is reachable but knows no flaws."""

    available = True

    def __init__(self, base_url: str | None = None) -> None:
        self.base_url = base_url

    def get_flaw(self, vuln_id: str) -> None:
        return None


@patch("fath_cuan.converters.osv._fetch_nvd", return_value=None)
@patch("fath_cuan.converters.osv._fetch_upstream_osv", return_value=None)
@patch("fath_cuan.osidb.OsidbClient", _AvailableOsidb)
def test_osidb_enabled_message_keeps_stdout_json(mock_osv: object, mock_nvd: object) -> None:
    """--osidb --stdout: the status line goes to stderr, stdout stays a JSON document."""
    runner = CliRunner()
    result = runner.invoke(
        main,
        ["process", "--osidb", "--stdout", "--format", "osv", "-"],
        input=json.dumps(SAMPLE_INPUT_DATA),
    )
    assert result.exit_code == 0, result.output
    assert "OSIDB enrichment enabled" in result.stderr
    assert json.loads(result.stdout)["id"] == "x_RHLW-CVE-2024-25710-1.0.0"


class TestUpstreamSbomOption:
    """--upstream-sbom on process, refresh, index create and index migrate."""

    @pytest.mark.parametrize("content", ["null", "[]", '"text"'])
    def test_sbom_that_is_not_an_object_is_a_clean_error(
        self, tmp_path: Path, content: str
    ) -> None:
        sbom_file = tmp_path / "odd.bom.json"
        sbom_file.write_text(content)
        result = CliRunner().invoke(
            main,
            ["process", "--stdout", "--format", "osv", "--upstream-sbom", str(sbom_file), "-"],
            input=json.dumps(SAMPLE_INPUT_DATA),
        )
        assert result.exit_code == 1
        assert "is not a JSON object" in result.stderr
        assert result.exception is None or isinstance(result.exception, SystemExit)

    def test_undecodable_file_is_a_clean_error(self, tmp_path: Path) -> None:
        sbom_file = tmp_path / "bad.bom.json"
        sbom_file.write_bytes(b"\xff\xfe\x00 not utf-8")
        result = CliRunner().invoke(
            main,
            ["process", "--stdout", "--format", "osv", "--upstream-sbom", str(sbom_file), "-"],
            input=json.dumps(SAMPLE_INPUT_DATA),
        )
        assert result.exit_code == 1
        assert "cannot read --upstream-sbom" in result.stderr
        assert "Traceback" not in result.output

    @patch("fath_cuan.converters.osv._fetch_nvd", return_value=None)
    @patch("fath_cuan.converters.osv._fetch_upstream_osv", return_value=None)
    def test_pypi_index_is_skipped_without_a_pedigree_warning(
        self, mock_osv: object, mock_nvd: object, tmp_path: Path
    ) -> None:
        pypi_index = {
            "buildId": "P1",
            "ecosystem": "pypi",
            "version": {"upstream": "7.6.12", "full": "7.6.12+rhlw.1", "b": 1, "n": 0},
            "primaryPurl": "pkg:pypi/coverage@7.6.12%2Brhlw.1",
            "purls": ["pkg:pypi/coverage@7.6.12%2Brhlw.1"],
            "vulns": ["CVE-2024-25710"],
            "created": "2026-07-15T14:02:27+00:00",
        }
        result = CliRunner().invoke(
            main,
            [
                "process",
                "--stdout",
                "--format",
                "osv",
                "--upstream-sbom",
                str(_pedigree_sbom_file(tmp_path)),
                "-",
            ],
            input=json.dumps(pypi_index),
        )
        assert result.exit_code == 0, result.output
        assert "only Maven builds" in result.stderr
        assert "pedigree ancestor" not in result.stderr
        assert json.loads(result.stdout)["id"] == "x_RHLW-CVE-2024-25710-7.6.12"

    @patch("fath_cuan.converters.osv._fetch_nvd", return_value=None)
    @patch("fath_cuan.converters.osv._fetch_upstream_osv", return_value=None)
    def test_refresh(self, mock_osv: object, mock_nvd: object, tmp_path: Path) -> None:
        from tests.test_oci import FakeRegistry

        build_index = {
            "ecosystem": "maven",
            "version": {"upstream": "1.0.0", "full": "1.0.0.rhlw-00001"},
            "primaryPurl": "pkg:maven/org.example/artifact@1.0.0.rhlw-00001",
            "purls": ["pkg:maven/org.example/artifact@1.0.0.rhlw-00001"],
            "vulns": ["CVE-2024-25710"],
            "created": "2026-07-15T14:02:27+00:00",
        }
        reg = FakeRegistry(
            {
                ("quay.io/example/img:tag", "application/vnd.lightwell.build-index.v1+json"): [
                    json.dumps(build_index).encode()
                ]
            }
        )
        with patch("fath_cuan.cli._build_registry", return_value=reg):
            result = CliRunner().invoke(
                main,
                [
                    "refresh",
                    "quay.io/example/img:tag",
                    "--stdout",
                    "--upstream-sbom",
                    str(_pedigree_sbom_file(tmp_path)),
                ],
            )
        assert result.exit_code == 0, result.output
        assert json.loads(result.stdout)["id"] == "x_RHLW-CVE-2024-25710-1.0"
        assert "Upstream base from the SBOM pedigree: 1.0" in result.stderr

    def test_index_migrate(self, tmp_path: Path) -> None:
        legacy = tmp_path / "gav-index.json"
        legacy.write_text(json.dumps(SAMPLE_INPUT_DATA))
        result = CliRunner().invoke(
            main,
            [
                "index",
                "migrate",
                "--source-legacy-index",
                str(legacy),
                "--upstream-sbom",
                str(_pedigree_sbom_file(tmp_path)),
            ],
        )
        assert result.exit_code == 0, result.output
        assert json.loads(result.stdout)["version"]["upstream"] == "1.0"
        assert "Upstream base from the SBOM pedigree: 1.0" in result.stderr

    def test_index_create(self, tmp_path: Path) -> None:
        result = CliRunner().invoke(
            main,
            [
                "index",
                "create",
                "--gav",
                "org.example:artifact:1.0.0.rhlw-00001",
                "--version-local",
                "1.0.0.rhlw-00001",
                "--vuln",
                "CVE-2024-25710",
                "--b",
                "1",
                "--upstream-sbom",
                str(_pedigree_sbom_file(tmp_path)),
            ],
        )
        assert result.exit_code == 0, result.output
        assert json.loads(result.stdout)["version"]["upstream"] == "1.0"


class TestVerbosity:
    def _invoke_with_verbosity(self, flags: list[str]) -> None:
        runner = CliRunner()
        runner.invoke(main, [*flags, "process", "--help"])

    def test_default_is_warning(self) -> None:
        self._invoke_with_verbosity([])
        assert logging.root.level == logging.WARNING

    def test_v_sets_info(self) -> None:
        self._invoke_with_verbosity(["-v"])
        assert logging.root.level == logging.INFO

    def test_vv_sets_debug(self) -> None:
        self._invoke_with_verbosity(["-vv"])
        assert logging.root.level == logging.DEBUG

    def test_vvvvv_stays_debug(self) -> None:
        self._invoke_with_verbosity(["-vvvvv"])
        assert logging.root.level == logging.DEBUG
