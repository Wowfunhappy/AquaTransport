#!/usr/bin/env python3
import http.server,os,pathlib,ssl,subprocess,threading
from datetime import datetime,timedelta
from cryptography import x509
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID,ExtendedKeyUsageOID
ROOT=pathlib.Path(__file__).resolve().parents[1];out=ROOT/'build/portal-flow';out.mkdir(exist_ok=True)
certs=ROOT/'build/eap-matrix/certs';ca=x509.load_pem_x509_certificate((certs/'ca.pem').read_bytes());cakey=serialization.load_pem_private_key((certs/'ca.key').read_bytes(),None)
key=rsa.generate_private_key(public_exponent=65537,key_size=2048);now=datetime.utcnow()
cert=x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,'localhost')])).issuer_name(ca.subject).public_key(key.public_key()).serial_number(50).not_valid_before(now-timedelta(minutes=1)).not_valid_after(now+timedelta(days=1)).add_extension(x509.SubjectAlternativeName([x509.DNSName('localhost')]),False).add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),False).sign(cakey,hashes.SHA256())
(out/'server.pem').write_bytes(cert.public_bytes(serialization.Encoding.PEM));(out/'server.key').write_bytes(key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.TraditionalOpenSSL,serialization.NoEncryption()));(out/'server.key').chmod(0o600)
(out/'ca.der').write_bytes(ca.public_bytes(serialization.Encoding.DER));(out/'startup').mkdir(exist_ok=True);(out/'runtime').mkdir(exist_ok=True)
(out/'startup/disabled.txt').write_text('portal-flow-test\n');(out/'runtime/flags.txt').write_text('disable-modern-airdrop\ndisable-maps-fixes\n')
state={'logged_in':False,'tls':[]}
class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self,*args):pass
    def reply(self,code,body=b'',headers=None):
        self.send_response(code)
        for k,v in (headers or {}).items():self.send_header(k,v)
        self.send_header('Content-Length',str(len(body)));self.end_headers();self.wfile.write(body)
    def do_GET(self):
        if isinstance(self.connection,ssl.SSLSocket):state['tls'].append(self.connection.version())
        if self.path=='/hotspot-detect.html':
            if state['logged_in']:self.reply(200,b'<HTML><HEAD><TITLE>Success</TITLE></HEAD><BODY>Success</BODY></HTML>')
            else:self.reply(302,headers={'Location':f'https://localhost:{secure.server_port}/login'})
        elif self.path=='/login':self.reply(200,b'LOGIN',{'Set-Cookie':'aq_portal=ready; Secure; HttpOnly'})
        elif self.path=='/done' and state['logged_in']:self.reply(200,b'PORTAL-OK')
        else:self.reply(404)
    def do_POST(self):
        body=self.rfile.read(int(self.headers.get('Content-Length','0')))
        if self.path!='/login' or body!=b'username=test&password=synthetic' or self.headers.get('Cookie')!='aq_portal=ready':self.reply(403);return
        state['logged_in']=True;self.reply(303,headers={'Location':'/done'})
plain=http.server.ThreadingHTTPServer(('127.0.0.1',0),Handler);secure=http.server.ThreadingHTTPServer(('127.0.0.1',0),Handler)
ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);ctx.minimum_version=ctx.maximum_version=ssl.TLSVersion.TLSv1_3;ctx.load_cert_chain(out/'server.pem',out/'server.key');secure.socket=ctx.wrap_socket(secure.socket,server_side=True)
for server in [plain,secure]:threading.Thread(target=server.serve_forever,daemon=True).start()
subprocess.run(['clang','-arch','x86_64','-arch','i386','-mmacosx-version-min=10.6','-Wno-deprecated-declarations','-framework','Foundation','-framework','Security',str(ROOT/'tools/portal-flow-test.m'),'-o',str(out/'portal-flow-test')],check=True)
try:
    for arch in ['x86_64','i386']:
        state['logged_in']=False;env=os.environ.copy();env['AQUATRANSPORT_DIR']=str(out/'startup')
        subprocess.run(['arch','-'+arch,str(out/'portal-flow-test'),str(ROOT/'build/stage/usr/share/aquatransport/aquatransport_engine.dylib'),str(out/'runtime'),str(out/'ca.der'),f'http://127.0.0.1:{plain.server_port}',f'https://localhost:{secure.server_port}'],env=env,check=True)
    assert state['tls'] and all(x=='TLSv1.3' for x in state['tls']);print('PASS server confirmed TLS 1.3 for portal HTTPS requests')
finally:plain.shutdown();secure.shutdown()
