#!/usr/bin/env python3
"""Generate isolated EAP test identities and signed OCSP fixtures under build/."""
import argparse,os,pathlib,shutil,subprocess
from datetime import datetime,timedelta
from cryptography import x509
from cryptography.x509 import ocsp
from cryptography.hazmat.primitives import hashes,serialization
ROOT=pathlib.Path(__file__).resolve().parents[1]
p=argparse.ArgumentParser();p.add_argument('--import-certs',type=pathlib.Path);p.add_argument('--suite192',action='store_true');args=p.parse_args()
os.umask(0o077);base=ROOT/('build/eap-matrix-192' if args.suite192 else 'build/eap-matrix');certs=base/'certs';certs.mkdir(parents=True,exist_ok=True)
if args.import_certs:
    for name in ['ca.key','ca.pem','server.key','server.pem','client.key','client.pem','client.p12']:
        shutil.copyfile(args.import_certs/name,certs/name)
config=certs/'openssl.cnf'
config.write_text('''[req]
distinguished_name=dn
[dn]
[ca]
basicConstraints=critical,CA:true
keyUsage=critical,keyCertSign,cRLSign
subjectKeyIdentifier=hash
[server]
basicConstraints=critical,CA:false
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=DNS:aquatransport-eap.test
[client]
basicConstraints=critical,CA:false
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=clientAuth
''')
def openssl(*args):subprocess.run(['openssl',*map(str,args)],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
def new_key(name):
    if not args.suite192:return ['-newkey','rsa:2048']
    path=certs/(name+'.key');openssl('ecparam','-name','secp384r1','-genkey','-noout','-out',path);return ['-key',path]
def strong_signature(name):
    if not args.suite192:return
    path=certs/(name+'.pem');original=x509.load_pem_x509_certificate(path.read_bytes())
    issuer=serialization.load_pem_private_key((certs/'ca.key').read_bytes(),None)
    builder=x509.CertificateBuilder().subject_name(original.subject).issuer_name(original.issuer).public_key(original.public_key()).serial_number(original.serial_number).not_valid_before(original.not_valid_before).not_valid_after(original.not_valid_after)
    for extension in original.extensions:builder=builder.add_extension(extension.value,extension.critical)
    path.write_bytes(builder.sign(issuer,hashes.SHA384()).public_bytes(serialization.Encoding.PEM))
if not (certs/'ca.pem').exists():
    openssl('req','-new','-x509',*new_key('ca'),'-nodes','-sha384' if args.suite192 else '-sha256','-days','30','-subj','/CN=AquaTransport EAP Test CA','-config',config,'-extensions','ca','-keyout',certs/'ca.key','-out',certs/'ca.pem')
strong_signature('ca')
for name,cn,serial,kind in [('server','aquatransport-eap.test',2,'server'),('client','AquaTransport Test Mac',3,'client'),('client2','AquaTransport Alternate Test Mac',4,'client')]:
    if not (certs/(name+'.pem')).exists():
        openssl('req','-new',*new_key(name),'-nodes','-sha384' if args.suite192 else '-sha256','-subj','/CN='+cn,'-config',config,'-keyout',certs/(name+'.key'),'-out',certs/(name+'.csr'))
        openssl('x509','-req','-in',certs/(name+'.csr'),'-CA',certs/'ca.pem','-CAkey',certs/'ca.key','-set_serial',str(serial),'-days','30','-sha384' if args.suite192 else '-sha256','-extfile',config,'-extensions',kind,'-out',certs/(name+'.pem'))
    strong_signature(name)
    if kind=='client':openssl('pkcs12','-export','-inkey',certs/(name+'.key'),'-in',certs/(name+'.pem'),'-certfile',certs/'ca.pem','-name',cn,'-passout','pass:aquatransport-test','-out',certs/(name+'.p12'))
for index,curve in enumerate(['prime256v1','secp384r1','secp521r1']):
    name='client-ec'+str(index);cn='AquaTransport EC test '+str(index)
    if not (certs/(name+'.pem')).exists():
        openssl('ecparam','-name',curve,'-genkey','-noout','-out',certs/(name+'.key'))
        openssl('req','-new','-key',certs/(name+'.key'),'-subj','/CN='+cn,'-config',config,'-out',certs/(name+'.csr'))
        openssl('x509','-req','-in',certs/(name+'.csr'),'-CA',certs/'ca.pem','-CAkey',certs/'ca.key','-set_serial',str(10+index),'-days','30','-sha384' if args.suite192 else '-sha256','-extfile',config,'-extensions','client','-out',certs/(name+'.pem'))
    strong_signature(name)
    openssl('pkcs12','-export','-inkey',certs/(name+'.key'),'-in',certs/(name+'.pem'),'-certfile',certs/'ca.pem','-name',cn,'-passout','pass:aquatransport-test','-out',certs/(name+'.p12'))
if not (certs/'client-untrusted.pem').exists():
    openssl('req','-new','-x509','-newkey','rsa:2048','-nodes','-sha256','-days','30','-subj','/CN=Untrusted test identity','-config',config,'-extensions','client','-keyout',certs/'client-untrusted.key','-out',certs/'client-untrusted.pem')
openssl('pkcs12','-export','-inkey',certs/'client-untrusted.key','-in',certs/'client-untrusted.pem','-name','Untrusted test identity','-passout','pass:aquatransport-test','-out',certs/'client-untrusted.p12')
ca=x509.load_pem_x509_certificate((certs/'ca.pem').read_bytes());leaf=x509.load_pem_x509_certificate((certs/'server.pem').read_bytes());key=serialization.load_pem_private_key((certs/'ca.key').read_bytes(),None)
now=datetime.utcnow();assert ca.not_valid_after>now+timedelta(days=1),'Regenerate expired build fixtures before testing'
out=base/'ocsp';out.mkdir(exist_ok=True)
for name,status,last,next_update,revoked in [('good',ocsp.OCSPCertStatus.GOOD,now-timedelta(minutes=1),now+timedelta(days=1),None),('revoked',ocsp.OCSPCertStatus.REVOKED,now-timedelta(minutes=1),now+timedelta(days=1),now-timedelta(hours=1)),('expired',ocsp.OCSPCertStatus.GOOD,now-timedelta(days=2),now-timedelta(days=1),None),('unknown',ocsp.OCSPCertStatus.UNKNOWN,now-timedelta(minutes=1),now+timedelta(days=1),None)]:
    b=ocsp.OCSPResponseBuilder().add_response(leaf,ca,hashes.SHA1(),status,last,next_update,revoked,None).responder_id(ocsp.OCSPResponderEncoding.HASH,ca).certificates([ca])
    (out/(name+'.der')).write_bytes(b.sign(key,hashes.SHA384() if args.suite192 else hashes.SHA256()).public_bytes(serialization.Encoding.DER))
good=(out/'good.der').read_bytes();signature=ocsp.load_der_ocsp_response(good).signature;bad=bytearray(good);bad[good.index(signature)]^=1;(out/'bad-signature.der').write_bytes(bad)
print('Prepared synthetic identities and signed status fixtures:',certs)
