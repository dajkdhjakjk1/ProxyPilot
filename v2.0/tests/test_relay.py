"""Integration tests use loopback fixtures, never modify live system proxy settings."""
import base64
import contextlib
import datetime
import json
from pathlib import Path
import socket
import socketserver
import ssl
import struct
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'source'))
import core
import winproxy
import screening
import transport


class FixtureServer(socketserver.ThreadingTCPServer):
    allow_reuse_address=True
    daemon_threads=True
    def handle_error(self,*args):
        pass


@contextlib.contextmanager
def fixture(handler):
    server=FixtureServer(('127.0.0.1',0),handler)
    threading.Thread(target=server.serve_forever,daemon=True).start()
    try:
        yield server
    finally:
        server.shutdown()
        server.server_close()


class EchoConnect(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(10)
        header,extra=core.recv_headers(self.request)
        self.server.last_header=header
        self.request.sendall(b'HTTP/1.1 200 Connection Established\r\n\r\n')
        if extra:
            self.request.sendall(extra)
        while True:
            data=self.request.recv(65536)
            if not data:
                return
            self.request.sendall(data)


class HalfCloseConnect(socketserver.BaseRequestHandler):
    def handle(self):
        core.recv_headers(self.request)
        self.request.sendall(b'HTTP/1.1 200 OK\r\n\r\n')
        chunks=[]
        while True:
            part=self.request.recv(65536)
            if not part:
                break
            chunks.append(part)
        self.request.sendall(b'AFTER_EOF:'+b''.join(chunks))


@contextlib.contextmanager
def relay(proxy=None):
    server=core.RelayServer(0)
    if proxy:
        server.select_proxy(proxy)
    threading.Thread(target=server.serve_forever,daemon=True).start()
    try:
        yield server
    finally:
        server.select_proxy(None)
        server.shutdown()
        server.server_close()


def relay_client(server,request=b'CONNECT example.test:443 HTTP/1.1\r\nHost: example.test:443\r\n\r\n'):
    client=socket.create_connection(('127.0.0.1',server.port),timeout=5)
    client.sendall(request)
    return client


def make_contexts(tmp):
    fixture_data=json.loads((Path(__file__).parent/'tls-fixture.json').read_text(encoding='utf-8-sig'))
    def der_length(length):
        if length<128: return bytes([length])
        value=length.to_bytes((length.bit_length()+7)//8,'big')
        return bytes([0x80+len(value)])+value
    def integer(data):
        data=data.lstrip(b'\x00') or b'\x00'
        if data[0]&0x80: data=b'\x00'+data
        return b'\x02'+der_length(len(data))+data
    raw=integer(b'\x00')+b''.join(integer(base64.b64decode(fixture_data[field])) for field in ['Modulus','Exponent','D','P','Q','DP','DQ','InverseQ'])
    raw=b'\x30'+der_length(len(raw))+raw
    def pem(label,data):
        text=base64.b64encode(data).decode()
        return '-----BEGIN '+label+'-----\n'+'\n'.join(text[i:i+64] for i in range(0,len(text),64))+'\n-----END '+label+'-----\n'
    key_path=Path(tmp)/'key.pem';cert_path=Path(tmp)/'cert.pem'
    key_path.write_text(pem('RSA PRIVATE KEY',raw),encoding='ascii')
    cert_path.write_text(pem('CERTIFICATE',base64.b64decode(fixture_data['cert'])),encoding='ascii')
    server_ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_ctx.load_cert_chain(cert_path,key_path)
    return server_ctx, ssl.create_default_context(cafile=str(cert_path))


class Tests(unittest.TestCase):
    def test_public_only_and_protocol_parsing(self):
        for text in ['127.0.0.1:8080','10.0.0.1:80','192.168.1.1:80','169.254.169.254:80','224.0.0.1:80',
                     '[::1]:80','http://user:pass@8.8.8.8:80','file://8.8.8.8:80','example.com:80','8.8.8.8:99999',
                     '8.8.8.8:80/path','https://8.8.8.8:443']:
            self.assertIsNone(core.parse_proxy(text),text)
        self.assertEqual(core.parse_proxy('socks5://8.8.8.8:1080').scheme,'socks5')
        self.assertEqual(core.parse_proxy('1.1.1.1:8080').port,8080)

    def test_json_country_dedup(self):
        data=json.dumps([{'proxy':'http://8.8.8.8:80','geolocation':{'country':'US'}},
                         {'proxy':'http://8.8.8.8:80','geolocation':{'country':'US'}},
                         {'proxy':'http://127.0.0.1:80'}])
        result=core.parse_source(data,'test','json')
        self.assertEqual(len(result),1)
        self.assertEqual(result[0].country,'US')

    def test_cancelled_batch_starts_no_probes(self):
        event=transport.StopToken();event.set()
        with patch.object(transport,'primary') as check:
            screening.run([core.Proxy('http','8.8.8.8',80)], set(), {}, set(), [], {}, lambda *_:None, event)
            check.assert_not_called()

    def test_http_connect(self):
        with fixture(EchoConnect) as server:
            p=core.Proxy('http','127.0.0.1',server.server_address[1])
            with core.open_tunnel(p,'example.test',443) as conn:
                conn.sendall(b'hello')
                self.assertEqual(core.recv_exact(conn,5),b'hello')
            self.assertIn(b'CONNECT example.test:443',server.last_header)

    def test_socks5_remote_dns_and_fragmented_reply(self):
        class Socks(socketserver.BaseRequestHandler):
            def handle(self):
                self.server.hello=core.recv_exact(self.request,3)
                self.request.sendall(b'\x05\x00')
                head=core.recv_exact(self.request,5)
                self.server.hostname=core.recv_exact(self.request,head[4])
                self.server.port=struct.unpack('!H',core.recv_exact(self.request,2))[0]
                for piece in [b'\x05',b'\x00\x00',b'\x03\x03abc',b'\x00\x50']:
                    self.request.sendall(piece)
                self.request.sendall(b'OK')
        with fixture(Socks) as server:
            p=core.Proxy('socks5','127.0.0.1',server.server_address[1])
            with core.open_tunnel(p,'example.test',443) as conn:
                self.assertEqual(core.recv_exact(conn,2),b'OK')
            self.assertEqual(server.hostname,b'example.test')
            self.assertEqual(server.hello,b'\x05\x01\x00')
            self.assertEqual(server.port,443)

    def test_socks4a_remote_dns(self):
        class Socks4(socketserver.BaseRequestHandler):
            def handle(self):
                self.server.header=core.recv_exact(self.request,9)
                name=b''
                while not name.endswith(b'\x00'):
                    name+=core.recv_exact(self.request,1)
                self.server.hostname=name
                self.request.sendall(b'\x00\x5a\x01\xbb\x00\x00\x00\x00OK')
        with fixture(Socks4) as server:
            p=core.Proxy('socks4','127.0.0.1',server.server_address[1])
            with core.open_tunnel(p,'example.test',443) as conn:
                self.assertEqual(core.recv_exact(conn,2),b'OK')
            self.assertEqual(server.hostname,b'example.test\x00')

    def test_inactive_relay_fails_closed(self):
        with relay() as server, relay_client(server) as client:
            header,_=core.recv_headers(client)
            self.assertIn(b'503',header)

    def test_pac_served_without_active_node(self):
        with relay() as server, relay_client(server,b'GET /proxy.pac HTTP/1.1\r\nHost: localhost\r\n\r\n') as client:
            response=b''
            while part:=client.recv(4096): response+=part
            self.assertIn(b'application/x-ns-proxy-autoconfig',response)
            self.assertIn(b'antigravity.google',response)
            self.assertNotIn(b"PROXY 127.0.0.1:17890; DIRECT",response)

    def test_relay_2mb_stream_and_buffering(self):
        with fixture(EchoConnect) as upstream:
            p=core.Proxy('http','127.0.0.1',upstream.server_address[1])
            with relay(p) as server, relay_client(server) as client:
                header,extra=core.recv_headers(client)
                self.assertIn(b'200',header)
                payload=b'ABCD'*524288
                sender=threading.Thread(target=client.sendall,args=(payload,))
                sender.start()
                actual=core.recv_exact(client,len(payload))
                sender.join(5)
                self.assertEqual(actual,payload)

    def test_half_close_keeps_response_direction_alive(self):
        with fixture(HalfCloseConnect) as upstream:
            p=core.Proxy('http','127.0.0.1',upstream.server_address[1])
            with relay(p) as server, relay_client(server) as client:
                core.recv_headers(client)
                client.sendall(b'body')
                client.shutdown(socket.SHUT_WR)
                self.assertEqual(core.recv_exact(client,14),b'AFTER_EOF:body')

    def test_switch_disconnects_existing_tunnels(self):
        with fixture(EchoConnect) as upstream:
            p=core.Proxy('http','127.0.0.1',upstream.server_address[1])
            with relay(p) as server, relay_client(server) as client:
                core.recv_headers(client)
                server.select_proxy(None)
                try:
                    self.assertEqual(client.recv(1),b'')
                except ConnectionResetError:
                    pass

    def test_disallow_plaintext_and_other_ports(self):
        with relay(core.Proxy('http','127.0.0.1',9)) as server:
            for request,code in [(b'GET http://example.com/ HTTP/1.1\r\n\r\n',b'405'),
                                 (b'CONNECT example.com:25 HTTP/1.1\r\n\r\n',b'403'),
                                 (b'CONNECT 127.0.0.1:443 HTTP/1.1\r\n\r\n',b'403')]:
                with relay_client(server,request) as client:
                    head,_=core.recv_headers(client)
                    self.assertIn(code,head)

    def test_tls_verifies_certificates(self):
        with tempfile.TemporaryDirectory() as tmp:
            server_ctx,trusted=make_contexts(tmp)
            class TLSConnect(socketserver.BaseRequestHandler):
                def handle(self):
                    core.recv_headers(self.request)
                    self.request.sendall(b'HTTP/1.1 200 OK\r\n\r\n')
                    with server_ctx.wrap_socket(self.request,server_side=True) as tls:
                        core.recv_headers(tls)
                        tls.sendall(b'HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello')
            with fixture(TLSConnect) as upstream:
                p=core.Proxy('http','127.0.0.1',upstream.server_address[1])
                with self.assertRaises(ssl.SSLCertVerificationError):
                    transport.https_request(p,'example.test')
                self.assertEqual(transport.https_request(p,'example.test',context=trusted),(200,b'hello'))
                with relay(p) as server:
                    local=core.Proxy('http','127.0.0.1',server.port)
                    self.assertEqual(transport.https_request(local,'example.test',context=trusted),(200,b'hello'))

    def test_system_settings_backup_restore_and_external_changes(self):
        original={'flags':13,'server':'https=example.test:1234','bypass':'<local>','pac':'https://example.test/proxy.pac'}
        class Adapter:
            def __init__(self): self.settings=dict(original)
            def read(self): return dict(self.settings)
            def write(self,s): self.settings=dict(s)
        with tempfile.TemporaryDirectory() as tmp:
            adapter=Adapter();path=Path(tmp)/'backup.json'
            lease=winproxy.ProxyLease(path,adapter)
            lease.enable('ai',17890,launch_watchdog=False)
            self.assertEqual(adapter.settings['pac'],'http://127.0.0.1:17890/proxy.pac')
            self.assertTrue(path.exists())
            lease.disable()
            self.assertEqual(adapter.settings,original)
            self.assertFalse(path.exists())
            lease.enable('system',17890,launch_watchdog=False)
            adapter.settings['server']='https=other-app:8888'
            lease.disable()
            self.assertEqual(adapter.settings['server'],'https=other-app:8888')
            self.assertFalse(path.exists())

    def test_stale_watchdog_token_cannot_restore_new_session(self):
        original={'flags':1,'server':'','bypass':'','pac':''}
        class Adapter:
            def read(self): return original
            def write(self,s): raise AssertionError('must not write')
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/'backup.json'
            winproxy.atomic_json(path,{'token':'new','original':original,'expected':original})
            winproxy.restore(path,Adapter(),token='old')
            self.assertTrue(path.exists())


if __name__=='__main__':
    unittest.main(verbosity=2)
