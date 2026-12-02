import os
import socket
import subprocess
import sys
from pathlib import Path
from unittest import mock

import pytest
from cryptography.exceptions import InvalidSignature

from acxelin_core import tls
import support
from acxelin_core.pki import generate, key_pem, signers
from acxelin_core.openssl import Connection, _names, _self_signed
from support import REASON


@pytest.fixture
def connection():
    if REASON:
        pytest.skip(REASON)
    ctx = support.client_context(verify=False)
    raw, peer = socket.socketpair()
    conn = Connection(ctx, raw, 1)
    try:
        yield conn
    finally:
        conn.close()
        peer.close()
        ctx.close()


@pytest.mark.skipif(bool(REASON), reason=REASON or '')
@pytest.mark.parametrize('operation', [
    'conn.pending()', 'conn.version', 'conn.cipher', 'conn.group', 'conn.peer_certificate()',
    'conn.peer_chain()', 'conn.export("test", b"")', 'conn.recv()', 'conn.sendall(b"test")', 'conn.handshake()',
])
def test_closed_connection_operations_raise_instead_of_crashing(operation):
    code = '''
import socket
try:
    import resource
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
except ImportError:
    pass
from acxelin_core import tls
from acxelin_core.openssl import Connection
ctx = tls.client_context(tls.Policy("probe", "X25519MLKEM768", None, "TLS_AES_256_GCM_SHA384"), verify=False)
raw, peer = socket.socketpair()
conn = Connection(ctx, raw, 1)
conn.close()
peer.close()
try:
    OPERATION
except tls.TLSError:
    pass
else:
    raise AssertionError('closed connection was accepted')
'''.replace('OPERATION', operation)
    result = subprocess.run([sys.executable, '-c', code], capture_output=True, timeout=10)
    assert result.returncode == 0, result.stderr.decode(errors='replace')


def test_close_frees_ssl_even_when_shutdown_fails(connection):
    lib = tls.lib()
    with mock.patch.object(connection, '_shutdown', side_effect=OSError('socket closed')):
        with mock.patch.object(lib, 'SSL_free', wraps=lib.SSL_free) as free:
            connection.close()
            free.assert_called_once()
            connection.close()
            free.assert_called_once()
    assert connection.sock.fileno() == -1


def test_closed_context_rejects_new_connections(connection):
    connection.ctx.close()
    raw, peer = socket.socketpair()
    try:
        with pytest.raises(tls.TLSError, match='closed'):
            connection.ctx.wrap(raw)
        assert raw.fileno() == -1
    finally:
        raw.close()
        peer.close()


def test_windows_loader_prefers_the_configured_directory(tmp_path, monkeypatch):
    pinned, other = tmp_path / 'pinned', tmp_path / 'zpath'
    pinned.mkdir()
    other.mkdir()
    for folder in (pinned, other):
        (folder / 'libssl-3-x64.dll').touch()
    (other / 'libssl-4-x64.dll').touch()
    monkeypatch.setenv('PATH', str(other))
    monkeypatch.setenv('ACXELIN_OPENSSL', str(pinned))
    with mock.patch('acxelin_core.openssl.platform.system', return_value='Windows'):
        assert _names('ssl')[0] == str(pinned / 'libssl-3-x64.dll')


def test_windows_loader_skips_an_unpaired_crypto_dll(tmp_path, monkeypatch):
    from acxelin_core import openssl

    for filename in ('libcrypto-4-x64.dll', 'libcrypto-3-x64.dll', 'libssl-3-x64.dll'):
        (tmp_path / filename).touch()
    monkeypatch.setenv('ACXELIN_OPENSSL', str(tmp_path))
    monkeypatch.setenv('PATH', '')
    monkeypatch.setattr(openssl.platform, 'system', lambda: 'Windows')
    monkeypatch.setattr(openssl.ctypes, 'CDLL', lambda path, **kwargs: Path(path).name)
    assert openssl._libraries() == ('libcrypto-3-x64.dll', 'libssl-3-x64.dll')


def test_exporter_uses_the_encoded_label_length(connection):
    with mock.patch.object(tls.lib(), 'SSL_export_keying_material', return_value=1) as export:
        connection.export('é', b'context')
    assert export.call_args.args[3:5] == ('é'.encode(), len('é'.encode()))


def test_self_issued_rollover_certificate_is_not_removed_as_a_root(tmp_path):
    from acxelin_core.pki import CA, cert_pem
    root = CA.init(tmp_path / 'root', 'Same Name')
    rollover = CA.init(tmp_path / 'rollover', 'Same Name', parent=root)
    assert rollover.cert.subject == rollover.cert.issuer
    with pytest.raises(InvalidSignature):
        rollover.cert.verify_directly_issued_by(rollover.cert)
    assert not _self_signed(cert_pem(rollover.cert))
    assert _self_signed(cert_pem(root.cert))


def test_private_key_bio_allocation_failure_never_reaches_the_parser(connection, tmp_path):
    path = tmp_path / 'key.pem'
    path.write_bytes(key_pem(generate('ML-DSA-65')))
    lib = tls.lib()
    with mock.patch.object(lib, 'BIO_new_mem_buf', return_value=None):
        with mock.patch.object(lib, 'PEM_read_bio_PrivateKey', side_effect=AssertionError('NULL BIO reached parser')):
            with pytest.raises(tls.TLSError, match='allocat'):
                connection.ctx._use_key(path, None)


def test_an_encrypted_key_that_will_not_parse_is_called_a_wrong_passphrase(connection, tmp_path):
    path = tmp_path / 'key.pem'
    path.write_bytes(b'-----BEGIN ENCRYPTED PRIVATE KEY-----\nMIIBAjBdBgkqhkiG9w0BBQ0wUDAvBgkqhkiG9w0BBQwwIgQQ\n-----END ENCRYPTED PRIVATE KEY-----\n')
    with pytest.raises(tls.TLSError, match='wrong passphrase'):
        connection.ctx._use_key(path, b'nope')


@pytest.mark.skipif(bool(REASON), reason=REASON or '')
@pytest.mark.parametrize('operation', ['sign', 'verify'])
def test_signer_digest_allocation_failure_never_reaches_initialization(operation):
    lib = tls.lib()
    signer = signers.OpenSSLSigner(key_pem(generate('ML-DSA-65')))
    with mock.patch.object(lib, 'EVP_MD_CTX_new', return_value=None):
        if operation == 'sign':
            with mock.patch.object(lib, 'EVP_DigestSignInit_ex', side_effect=AssertionError('NULL digest reached signing')):
                with pytest.raises(signers.SignerError, match='allocat'):
                    signer.sign(b'data')
        else:
            with mock.patch.object(lib, 'EVP_DigestVerifyInit_ex', side_effect=AssertionError('NULL digest reached verification')):
                assert not signers.verify(signer.spki, b'data', b'signature')


@pytest.mark.skipif(bool(REASON), reason=REASON or '')
def test_self_issued_rollover_chain_connects_to_the_original_root(tmp_path):
    from acxelin_core.pki import CA
    from acxelin_core.server import Server
    root = CA.init(tmp_path / 'root', 'Same Name')
    rollover = CA.init(tmp_path / 'rollover', 'Same Name', parent=root)
    folder, _ = rollover.issue('localhost', 'server')
    make = lambda: support.server_context(folder / 'chain.pem', folder / 'key.pem')
    server = Server(('127.0.0.1', 0), make, lambda conn, addr: conn.sendall(b'rollover'))
    server.start()
    try:
        with tls.connect('127.0.0.1', server.port, support.client_context(root.anchor), 'localhost') as conn:
            assert conn.recv() == b'rollover'
            assert len(conn.peer_chain()) == 3
    finally:
        server.stop(1)


@pytest.mark.skipif(bool(REASON), reason=REASON or '')
@pytest.mark.parametrize('operation', ['load', 'generate'])
def test_signer_bio_allocation_failure_never_reaches_the_parser(operation):
    lib = tls.lib()
    if operation == 'load':
        with mock.patch.object(lib, 'BIO_new_mem_buf', return_value=None):
            with mock.patch.object(lib, 'PEM_read_bio_PrivateKey', side_effect=AssertionError('NULL BIO reached parser')):
                with pytest.raises(signers.SignerError, match='allocat'):
                    signers.OpenSSLSigner(key_pem(generate('ML-DSA-65')))
    else:
        with mock.patch.object(lib, 'BIO_new', return_value=None):
            with mock.patch.object(lib, 'PEM_write_bio_PKCS8PrivateKey', side_effect=AssertionError('NULL BIO reached writer')):
                with pytest.raises(signers.SignerError, match='allocat'):
                    signers.OpenSSLSigner.generate('ML-DSA-65')


@pytest.mark.skipif(bool(REASON), reason=REASON or '')
def test_chain_loads_without_a_writable_temporary_directory_and_still_leaves_out_the_root(tmp_path):
    """A read-only root filesystem (docker run --read-only) has no temporary directory; the chain is built in memory."""
    import ctypes
    import tempfile
    from acxelin_core.pki import CA
    from acxelin_core.server import Server
    root = CA.init(tmp_path / 'root', 'Root')
    issuing = CA.init(tmp_path / 'issuing', 'Issuing', parent=root)
    for ca, extra in ((root, 0), (issuing, 1)):
        folder, _ = ca.issue('localhost', 'server', out=tmp_path / ca.root.name / 'srv')
        assert b'BEGIN CERTIFICATE' in (folder / 'chain.pem').read_bytes().split(b'END CERTIFICATE')[-2], 'chain.pem holds the root'
        with mock.patch.object(tempfile, 'mkstemp', side_effect=OSError('No usable temporary directory found')):
            ctx = support.server_context(folder / 'chain.pem', folder / 'key.pem')
        sent = ctypes.c_void_p()
        tls.lib().SSL_CTX_ctrl(ctx.ptr, 82, 0, ctypes.byref(sent))  # SSL_CTRL_GET_CHAIN_CERTS: what follows the leaf on the wire
        assert (tls.lib().OPENSSL_sk_num(sent) if sent.value else 0) == extra, 'the self-signed root is never sent'
        server = Server(('127.0.0.1', 0), lambda: ctx, lambda conn, addr: conn.sendall(b'ok'))
        server.start()
        try:
            with tls.connect('127.0.0.1', server.port, support.client_context(root.anchor), 'localhost') as conn:
                assert conn.recv() == b'ok'
        finally:
            server.stop(1)


def test_windows_finds_the_installers_copy_and_the_usual_folder_with_no_setting(tmp_path, monkeypatch):
    from acxelin_core import openssl

    own, usual = tmp_path / 'env' / 'openssl', tmp_path / 'pf' / 'OpenSSL-Win64' / 'bin'
    for folder in (own, usual):
        folder.mkdir(parents=True)
        (folder / 'libssl-3-x64.dll').touch()
    monkeypatch.delenv('ACXELIN_OPENSSL', raising=False)
    monkeypatch.setenv('PATH', '')
    monkeypatch.setenv('ProgramFiles', str(tmp_path / 'pf'))
    monkeypatch.delenv('ProgramW6432', raising=False)
    monkeypatch.setattr(openssl.sys, 'prefix', str(tmp_path / 'env'))
    monkeypatch.setattr(openssl.platform, 'system', lambda: 'Windows')
    assert _names('ssl') == [str(own / 'libssl-3-x64.dll'), str(usual / 'libssl-3-x64.dll')]


def test_windows_passes_over_a_build_that_says_it_is_older_than_3_5(tmp_path, monkeypatch):
    from acxelin_core import openssl

    old, new = tmp_path / 'git', tmp_path / 'new'
    for folder in (old, new):
        folder.mkdir()
        (folder / 'libssl-3-x64.dll').touch()
    monkeypatch.setenv('PATH', os.pathsep.join([str(old), str(new)]))
    monkeypatch.delenv('ACXELIN_OPENSSL', raising=False)
    monkeypatch.setattr(openssl.platform, 'system', lambda: 'Windows')
    monkeypatch.setattr(openssl, '_dll_version', lambda f: (3, 2) if str(old) in f else (3, 5))
    assert _names('ssl')[0] == str(new / 'libssl-3-x64.dll')


@pytest.mark.skipif(bool(REASON), reason=REASON or '')
@pytest.mark.parametrize('offer, agreed', [(['http/1.1', 'h2'], 'h2'), (['http/1.1'], None), ([], None)])
def test_a_server_agrees_the_first_of_its_protocols_the_client_offers_and_none_otherwise(tmp_path, offer, agreed):
    from acxelin_core.pki import CA
    from acxelin_core.server import Server
    root = CA.init(tmp_path / 'root', 'ALPN Root')
    folder, _ = root.issue('localhost', 'server')
    ctx = support.server_context(folder / 'chain.pem', folder / 'key.pem')
    ctx.set_alpn(['h2', 'acme-tls/1'])
    server = Server(('127.0.0.1', 0), lambda: ctx, lambda conn, addr: conn.sendall(str(conn.alpn).encode()))
    server.start()
    try:
        client = support.client_context(root.anchor)
        if offer:
            client.set_alpn(offer)
        with tls.connect('127.0.0.1', server.port, client, 'localhost') as conn:
            assert conn.alpn == agreed and conn.recv() == str(agreed).encode()
    finally:
        server.stop(1)
