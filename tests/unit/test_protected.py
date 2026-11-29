"""Cross-platform tests for shared protected-path rules."""

import pytest

from app.safety.protected import PROTECTED_RULES, is_protected, normalize


@pytest.mark.parametrize(
    "path",
    [
        "sub/.git/config", "config/.env/x", ".ENV", ".Env.Local", "id_ed25519",
        ".npmrc", "credentials.json", "server.pfx", "cert.p12", "aws/credentials",
        ".ssh/id_rsa", ".gnupg/key", "cert.pem", "signing.key", "store.jks",
        "wallet.kdbx", ".pypirc", ".netrc", ".pgpass", "private-secret.txt",
        "module/.GITMODULES", "dir\\.AWS\\config", "folder/.env.production",
        "prod.env", "app.env", "config/Staging.ENV",
    ],
)
def test_protected_names_match_at_any_depth_and_case(path: str) -> None:
    assert is_protected(path)


@pytest.mark.parametrize("path", ["src/main.py", "config/example.env.sample", "environment.py", "src/monkey.py", "credentialed.py"])
def test_safe_names_are_not_protected(path: str) -> None:
    assert not is_protected(path)


def test_normalize_only_changes_slashes_outer_space_and_case() -> None:
    assert normalize("  SRC\\My File.PY  ") == "src/my file.py"
    assert normalize("a//b") == "a//b"
    assert len(PROTECTED_RULES) >= 20
