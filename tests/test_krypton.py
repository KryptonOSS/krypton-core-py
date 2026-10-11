import os
from pathlib import Path

import pytest

import krypton


def test_constants():
    assert krypton.VERSION
    assert krypton.KEY_LEN == 32
    assert krypton.NONCE_LEN == 12
    assert krypton.TAG_LEN == 16
    assert krypton.SALT_LEN == 32
    assert krypton.MAX_NAME_LEN == 255


def test_single_file_roundtrip(tmp_path: Path):
    src = tmp_path / "secret.pdf"
    src.write_bytes(b"attack at dawn" * 1000)

    container = tmp_path / "secret.krf"
    out = krypton.encrypt_file("correct horse", src, container)
    assert Path(out) == container
    assert container.exists()
    assert src.read_bytes() not in container.read_bytes()

    restored = tmp_path / "restored.pdf"
    name = krypton.decrypt_file("correct horse", container, restored)
    assert name == "secret.pdf"
    assert restored.read_bytes() == b"attack at dawn" * 1000


def test_encrypt_file_auto_name(tmp_path: Path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    src = tmp_path / "doc.txt"
    src.write_text("hello")
    out = krypton.encrypt_file("pw", src)
    assert Path(out).suffix == ".krf"
    assert Path(out).exists()


def test_decrypt_wrong_password(tmp_path: Path):
    src = tmp_path / "a.txt"
    src.write_text("data")
    container = tmp_path / "a.krf"
    krypton.encrypt_file("right", src, container)
    with pytest.raises(krypton.KryptonAuthenticationError):
        krypton.decrypt_file("wrong", container, tmp_path / "out.txt")


def test_tampered_container(tmp_path: Path):
    src = tmp_path / "a.txt"
    src.write_text("дata")
    container = tmp_path / "a.krf"
    krypton.encrypt_file("pw", src, container)
    data = bytearray(container.read_bytes())
    data[-1] ^= 0x01
    (tmp_path / "tampered.krf").write_bytes(bytes(data))
    with pytest.raises(krypton.KryptonError):
        krypton.decrypt_file("pw", tmp_path / "tampered.krf", tmp_path / "out.txt")


def test_vault_roundtrip(tmp_path: Path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    vault_dir = tmp_path / "myvault"
    vault = krypton.Vault(vault_dir)
    assert not vault.exists()

    vault.init("correct horse battery staple")
    assert vault.exists()
    assert vault.is_unlocked()
    assert vault.path() == str(vault_dir)

    with pytest.raises(krypton.KryptonVaultExistsError):
        vault.init("other")

    vault.lock()
    assert not vault.is_unlocked()
    with pytest.raises(krypton.KryptonVaultLockedError):
        vault.list()

    vault.unlock("correct horse battery staple")
    assert vault.is_unlocked()

    secret = tmp_path / "secret.pdf"
    secret.write_bytes(b"top secret")
    vault.add(secret)
    vault.add(secret, name="renamed.bin")

    entries = {e.name: e for e in vault.list()}
    assert set(entries) == {"secret.pdf", "renamed.bin"}
    assert entries["secret.pdf"].size == len(b"top secret")
    assert not entries["secret.pdf"].is_directory

    with pytest.raises(krypton.KryptonEntryExistsError):
        vault.add(secret)

    restored = tmp_path / "out"
    where = vault.extract("secret.pdf", restored)
    assert Path(where).read_bytes() == b"top secret"

    report = vault.verify("correct horse battery staple")
    assert report.total_entries == 2
    assert report.verified == 2
    assert report.missing == []
    assert report.corrupted == []

    vault.change_password("correct horse battery staple", "new secret")
    vault.lock()
    vault.unlock("new secret")
    assert vault.list()

    vault.remove("renamed.bin")
    assert "renamed.bin" not in [e.name for e in vault.list()]

    with pytest.raises(krypton.KryptonEntryNotFoundError):
        vault.extract("renamed.bin", tmp_path / "out2")


def test_vault_directory_tree(tmp_path: Path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    tree = tmp_path / "photos"
    (tree / "vacation").mkdir(parents=True)
    (tree / "vacation" / "img.png").write_bytes(b"\x89PNG")
    (tree / "notes.txt").write_text("hi")

    vault = krypton.Vault(tmp_path / "vault")
    vault.init("pw")
    vault.add(tree, name="pictures")

    entries = {e.name: e for e in vault.list()}
    assert "pictures" in entries
    assert entries["pictures"].is_directory

    out = tmp_path / "restored"
    vault.extract("pictures", out)
    assert (out / "vacation" / "img.png").read_bytes() == b"\x89PNG"
    assert (out / "notes.txt").read_text() == "hi"


def test_key_and_crypto():
    key = krypton.Key.generate()
    assert len(key.expose()) == 32
    assert repr(key) == "Key([REDACTED])"

    raw = bytes(range(32))
    key2 = krypton.Key.from_bytes(raw)
    assert key2.expose() == raw
    with pytest.raises(TypeError):
        krypton.Key.from_bytes(b"short")

    nonce, ct = krypton.seal(b"attack at dawn", key, b"context")
    assert len(nonce) == 12
    assert len(ct) == len(b"attack at dawn") + krypton.TAG_LEN
    assert krypton.open(ct, nonce, key, b"context") == b"attack at dawn"

    with pytest.raises(krypton.KryptonAuthenticationError):
        krypton.open(ct, nonce, key, b"different context")

    with pytest.raises(krypton.KryptonAuthenticationError):
        krypton.open(ct, nonce, krypton.Key.generate(), b"context")


def test_derive_key():
    params = krypton.KdfParams(m_cost_kib=8192, t_cost=1, p_cost=1)
    salt = bytes(32)
    k1 = krypton.derive_key(b"pw", salt, params)
    k2 = krypton.derive_key(b"pw", salt, params)
    k3 = krypton.derive_key(b"pw", b"\x01" * 32, params)
    assert k1.expose() == k2.expose()
    assert k1.expose() != k3.expose()


def test_kdf_params():
    params = krypton.KdfParams()
    assert params.m_cost_kib == 65536
    assert params.t_cost == 4
    assert params.p_cost == 4
    params.t_cost = 8
    assert params.t_cost == 8
    params.validate()

    with pytest.raises(krypton.KryptonInvalidKdfParamsError):
        krypton.KdfParams(t_cost=0)

    assert krypton.KdfParams.defaults().m_cost_kib == 65536


def test_sanitize():
    krypton.validate_new_name("report.pdf")
    with pytest.raises(krypton.KryptonInvalidEntryNameError):
        krypton.validate_new_name("../evil")
    assert krypton.sanitize_stored_name("ok.txt") == "ok.txt"
    with pytest.raises(krypton.KryptonInvalidEntryNameError):
        krypton.sanitize_stored_name("../../etc/passwd")


def test_secure_compare():
    assert krypton.secure_compare(b"abc", b"abc")
    assert not krypton.secure_compare(b"abc", b"abd")
    assert not krypton.secure_compare(b"abc", b"abcd")


def test_random_nonce_and_fill_random():
    n1 = krypton.random_nonce()
    n2 = krypton.random_nonce()
    assert len(n1) == 12
    assert n1 != n2

    buf = bytearray(b"x" * 64)
    krypton.fill_random(buf)
    assert len(buf) == 64


def test_error_hierarchy():
    assert issubclass(krypton.KryptonAuthenticationError, krypton.KryptonError)
    assert issubclass(krypton.KryptonVaultLockedError, krypton.KryptonError)