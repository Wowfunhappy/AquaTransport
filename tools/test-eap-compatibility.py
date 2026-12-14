#!/usr/bin/env python3
"""EAP cases for servers with less common behavior. Starts its own loopback servers.

Synthetic credentials only. Build the reference servers from hostapd with
eap-reference-hostapd.patch (FAST, PEAP, TTLS) and eap-reference-teap.patch (TEAP)."""
import argparse, hashlib, importlib.util, pathlib, socket, struct, subprocess, sys, tempfile, time
from datetime import datetime, timedelta
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import dh, rsa
from cryptography.x509 import ocsp
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
spec=importlib.util.spec_from_file_location('radius',pathlib.Path(__file__).with_name('test-eap-radius.py'))
radius=importlib.util.module_from_spec(spec);spec.loader.exec_module(radius)
ROOT=radius.ROOT;MATRIX=ROOT/'build/eap-matrix';HOST='127.0.0.1';NAME='aquatransport-eap.test'
USERS='''"aq-test" MSCHAPV2,GTC,TTLS-PAP "aq-test-password" [2]
"aq-gtc" GTC "aq-test-password" [2]
"aq-tls" TLS [2]
"aq-user-tls" TLS [2]
"aq-pwd" PWD "aq-test-password" [2]
"aq-machine" MSCHAPV2 "aq-machine-password" [2]
"aq-machine-pwd" PWD "aq-machine-password" [2]
"CN=AquaTransport Test Mac" TLS [2]
"/CN=AquaTransport Test Mac" TLS [2]
"aq-offer-tls" TLS,MSCHAPV2 "aq-test-password" [2]
"aq-offer-pwd" PWD,MSCHAPV2 "aq-test-password" [2]
"aq-offer-md5" MD5,MSCHAPV2 "aq-test-password" [2]
"aq-offer-gtc" GTC,MSCHAPV2 "aq-test-password" [2]
"aq-twice-pwd" TLS,PWD "aq-test-password" [2]
"aq-twice" TLS,MSCHAPV2 "aq-test-password" [2]
"aq-machine-tls" TLS [2]
"aq-machine-either" MSCHAPV2,TLS "aq-machine-password" [2]
'''
# The outer lines precede the wildcard that each server starts with.
SIM_USERS='''"0001010123456789" AKA [2]
"0001010999999999" AKA [2]
"6001010123456789" AKA' [2]
"2"* AKA [2]
"4"* AKA [2]
"7"* AKA' [2]
"8"* AKA' [2]
'''
SHARED='000102030405060708090a0b0c0d0e0f';MILENAGE=SHARED+':101112131415161718191a1b1c1d1e1f:000000000000'
METHODS=[('PAX',46,SHARED),('PSK',47,SHARED),('SAKE',48,SHARED+'101112131415161718191a1b1c1d1e1f'),('GPSK',51,SHARED+'101112131415161718191a1b1c1d1e1f'),('IKEV2',49,SHARED),('EKE',53,'"aq-test-password"'),('PWD',52,'"aq-test-password"')]
TLS12='[DISABLE-TLSv1.0][DISABLE-TLSv1.1][DISABLE-TLSv1.3]'
TLS13='[DISABLE-TLSv1.0][DISABLE-TLSv1.1][DISABLE-TLSv1.2][ENABLE-TLSv1.3]'

class Servers:
    def __init__(self,directory,fast,teap):
        self.directory=pathlib.Path(directory);self.binaries=dict.fromkeys(['TEAP','SIM']+[name for name,_,_ in METHODS if name!='PWD'],teap);self.fast=fast;self.running=[];self.waiting={};self.port=28400
        original=radius.Radius
        class Radius(original):
            def __init__(connection,host,port):self.ready(port);super().__init__(host,port)
        radius.Radius=Radius
        (self.directory/'clients').write_text('127.0.0.1 '+radius.SECRET.decode()+'\n')
    def start(self,method,tls,certificate=None,key=None,status=MATRIX/'ocsp/good.der',outer='',environment={},users=None,**extra):
        self.port+=1;port=self.port;base=self.directory/str(port);base.with_suffix('.users').write_text(users if users is not None else '* '+method+outer+'\n'+USERS)
        values={'driver':'none','interface':'lo0','logger_stdout':-1,'logger_stdout_level':1,'logger_syslog':0,'eap_server':1,
            'eap_user_file':base.with_suffix('.users'),'ca_cert':MATRIX/'certs/ca.pem','server_cert':certificate or MATRIX/'certs/server.pem',
            'private_key':key or MATRIX/'certs/server.key','radius_server_clients':self.directory/'clients','radius_server_auth_port':port,
            'tls_flags':tls,'tls_session_lifetime':3600,'openssl_ciphers':'DEFAULT:ADH-AES128-SHA:@SECLEVEL=0','fragment_size':800,
            'pac_opaque_encr_key':'000102030405060708090a0b0c0d0e0f','eap_fast_a_id':'101112131415161718191a1b1c1d1e1f',
            'eap_fast_a_id_info':'AquaTransport-Test','eap_fast_prov':3,'dh_file':MATRIX/'servers/dh.pem'}
        if status:values['ocsp_stapling_response']=status
        values.update(extra);base.with_suffix('.conf').write_text(''.join('%s=%s\n'%item for item in values.items()))
        self.waiting[port]=(self.binaries.get(method,self.fast),base,environment);return port
    def ready(self,port):
        """Run a server when a test first connects to it."""
        if port not in self.waiting:return
        binary,base,environment=self.waiting.pop(port)
        with open(base.with_suffix('.log'),'wb') as log:
            process=subprocess.Popen([binary,str(base.with_suffix('.conf'))],stdin=subprocess.DEVNULL,stdout=log,stderr=subprocess.STDOUT,env=dict(environment,OPENSSL_CONF='/dev/null'))
        self.running.append(process);time.sleep(0.7)
        assert process.poll() is None,'reference server did not start: '+base.with_suffix('.log').read_text(errors='replace')[-600:]
    def start_hlr(self):
        path=self.directory/'hlr.sock'
        process=subprocess.Popen([str(pathlib.Path(self.binaries['TEAP']).with_name('hlr_auc_gw')),'-s'+str(path),'-m'+str(MATRIX/'servers/sim-milenage')],stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        self.running.append(process);time.sleep(0.7);assert process.poll() is None,'the SIM key server did not start';return 'unix:'+str(path)
    def stop(self):
        for process in self.running:process.terminate()
        for process in self.running:process.wait(timeout=10)

def long_lived_server(directory):
    """A self-signed server certificate that outlives a 32-bit time_t."""
    key=rsa.generate_private_key(public_exponent=65537,key_size=2048);name=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,NAME)]);now=datetime.utcnow()
    certificate=(x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key()).serial_number(2040)
        .not_valid_before(now-timedelta(days=1)).not_valid_after(datetime(2040,1,1)).add_extension(x509.SubjectAlternativeName([x509.DNSName(NAME)]),False)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),False).sign(key,hashes.SHA256()))
    paths=[pathlib.Path(directory)/'long-lived.pem',pathlib.Path(directory)/'long-lived.key']
    paths[0].write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    paths[1].write_bytes(key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.TraditionalOpenSSL,serialization.NoEncryption()))
    return paths[0],paths[1],certificate.public_bytes(serialization.Encoding.DER)

def long_lived_status(directory):
    certs=MATRIX/'certs';load=lambda name:x509.load_pem_x509_certificate((certs/name).read_bytes());ca=load('ca.pem');now=datetime.utcnow()
    key=serialization.load_pem_private_key((certs/'ca.key').read_bytes(),None)
    response=(ocsp.OCSPResponseBuilder().add_response(load('server.pem'),ca,hashes.SHA1(),ocsp.OCSPCertStatus.GOOD,now-timedelta(minutes=1),datetime(2040,1,1),None,None)
        .responder_id(ocsp.OCSPResponderEncoding.HASH,ca).certificates([ca]).sign(key,hashes.SHA256()))
    path=pathlib.Path(directory)/'long-lived.der';path.write_bytes(response.public_bytes(serialization.Encoding.DER));return path

def restart_while_sending(client,port,config,fragment):
    """Abandon a session at the client's Nth partial flight, then authenticate again.

    Returns None when the exchange has fewer partial flights than requested."""
    client.config(config);user=config['UserName'];identity=struct.pack('!BBHB',2,0,len(user)+5,1)+user.encode()
    restarted=False;seen=0;server=radius.Radius(HOST,port);state=None;packet=identity
    for step in range(400):
        code,request,state,keys=server.exchange(packet,state,user);answer=client.packet(request)
        if code==2:
            if not restarted:return None
            assert answer[0]==1 and answer[4]==keys[17]+keys[16],'restarted session has the wrong result or keys';return step
        assert code==11 and answer[0]!=2 and answer[3],('authentication failed','after restart' if restarted else 'before restart',code,answer[:3],fragment)
        packet=answer[3]
        if not restarted and len(packet)>5 and packet[4]==config['Method'] and packet[5]&0x40:
            seen+=1
            if seen==fragment:restarted=True;server=radius.Radius(HOST,port);state=None;packet=identity
    raise AssertionError('exchange did not finish')

def authenticate_again(client,port,config,times=3,full=False,bound=False):
    """Run several authentications on one plugin, as periodic re-authentication does.

    With full set, no attempt may resume an earlier session. With bound set, every
    attempt must use a compound binding."""
    client.config(config);user=config['UserName'];rounds=[]
    for attempt in range(times):
        packet=struct.pack('!BBHB',2,attempt,len(user)+5,1)+user.encode();server=radius.Radius(HOST,port);state=None;flags=0
        for step in range(80):
            code,request,state,keys=server.exchange(packet,state,user);answer=client.packet(request);flags|=answer[5]
            if code==2:
                assert answer[0]==1 and answer[4]==keys[17]+keys[16],('wrong result or keys',attempt+1)
                assert not full or not flags&1,('a session was resumed',attempt+1);assert not bound or flags&4,('the tunnel was not bound',attempt+1)
                rounds.append(step+1);break
            assert code==11 and answer[0]!=2 and answer[3],('authentication failed','attempt',attempt+1,code,answer[:3]);packet=answer[3]
        else:raise AssertionError('exchange did not finish')
    return {'rounds':rounds}

def restart_anywhere(client,port,config):
    """Restart the login after each client answer, on the same plugin."""
    user=config['UserName'];identity=struct.pack('!BBHB',2,0,len(user)+5,1)+user.encode();stop=0
    while True:
        stop+=1;client.config(dict(config,TestFreshSession=stop));server=radius.Radius(HOST,port);state=None;packet=identity;answers=0;restarted=False
        for step in range(300):
            code,request,state,keys=server.exchange(packet,state,user);answer=client.packet(request)
            if code==2:
                assert answer[0]==1 and answer[4]==keys[17]+keys[16],('wrong result or keys',stop);break
            assert code==11 and answer[0]!=2 and answer[3],('authentication failed','after' if restarted else 'before','restart',stop,code,answer[:3]);packet=answer[3];answers+=1
            if not restarted and answers==stop:restarted=True;server=radius.Radius(HOST,port);state=None;packet=identity
        else:raise AssertionError('exchange did not finish')
        if not restarted:
            assert stop>1,'the login was never restarted';return {'restart points':stop-1}

def stray_messages(client,port,config):
    """Repeat each server message after the opening one under another identifier.

    A method must ignore such a message and go on with the login."""
    client.config(config);user=config['UserName'];packet=struct.pack('!BBHB',2,0,len(user)+5,1)+user.encode();server=radius.Radius(HOST,port);state=None;strays=0
    for step in range(60):
        code,request,state,keys=server.exchange(packet,state,user);answer=client.packet(request)
        if code==2:assert answer[0]==1 and answer[4]==keys[17]+keys[16] and strays,('wrong result or keys',answer[:3],strays);return {'stray messages':strays}
        assert code==11 and answer[0]!=2 and answer[3],('authentication failed',code,answer[:3],'after',strays,'stray messages');packet=answer[3]
        if step:
            stray=client.packet(request[:1]+bytes([request[1]+100&255])+request[2:]);assert stray[0]!=2,('a stray message ended the login',stray[:3],'step',step+1);strays+=1
    raise AssertionError('exchange did not finish')

def stray_acknowledgements(client,port,config):
    """Send a fragment acknowledgement before every server message that is not one.

    A method must ignore an acknowledgement when it has not sent a fragment."""
    client.config(config);user=config['UserName'];packet=struct.pack('!BBHB',2,0,len(user)+5,1)+user.encode();server=radius.Radius(HOST,port);state=None;strays=fragments=0
    for step in range(60):
        code,request,state,keys=server.exchange(packet,state,user)
        if code==11 and not (step and len(packet)>5 and packet[4]==config['Method'] and packet[5]&0x40):
            answer=client.packet(bytes([1,request[1]+100&255,0,5,config['Method']]));assert answer[0]!=2,('a stray acknowledgement ended the login',answer[:3],'step',step+1);strays+=1
        else:fragments+=code==11
        answer=client.packet(request)
        if code==2:assert answer[0]==1 and answer[4]==keys[17]+keys[16] and strays,('wrong result or keys',answer[:3],strays);return {'stray acknowledgements':strays,'client fragments':fragments}
        assert code==11 and answer[0]!=2 and answer[3],('authentication failed',code,answer[:3],'after',strays,'stray acknowledgements');packet=answer[3]
    raise AssertionError('exchange did not finish')

def repeated_messages(client,port,config):
    """Deliver every server message twice, as an access point does when an answer is lost.

    The second answer must be the same as the first."""
    client.config(config);user=config['UserName'];packet=struct.pack('!BBHB',2,0,len(user)+5,1)+user.encode();server=radius.Radius(HOST,port);state=None;repeats=0
    for step in range(120):
        code,request,state,keys=server.exchange(packet,state,user);answer=client.packet(request)
        if code==2:assert answer[0]==1 and answer[4]==keys[17]+keys[16] and repeats,('wrong result or keys',answer[:3],repeats);return {'repeated messages':repeats}
        assert code==11 and answer[0]!=2 and answer[3],('authentication failed',code,answer[:3],'after',repeats,'repeated messages')
        again=client.packet(request);assert again[0]!=2 and again[3]==answer[3],('the answer was not repeated',again[:3],'step',step+1,'message length',len(request));repeats+=1;packet=answer[3]
    raise AssertionError('exchange did not finish')

def split_messages(client,port,config,lengths,answer_prompt=None):
    """Deliver each server message in three pieces.

    lengths is 'first' for the total length on the first piece only, 'all' for every
    piece, or 'wrong' for a later piece that contradicts the first."""
    client.config(config,allow_input=True);user=config['UserName'];packet=struct.pack('!BBHB',2,0,len(user)+5,1)+user.encode();server=radius.Radius(HOST,port);state=None;pieces=prompts=0
    def deliver(message):
        nonlocal prompts
        result=client.packet(message)
        if result[1]==3 and answer_prompt:
            prompts+=1;assert prompts==1,'asked again after the answer';client.update_password(answer_prompt);result=client.packet(message);assert result[1]!=3,'asked again after the answer'
        return result
    for step in range(200):
        code,request,state,keys=server.exchange(packet,state,user)
        if code==11 and request[4]==config['Method'] and not request[5]&0xe0 and len(request)>70:
            body=request[6:];size=len(body)//3+1;parts=[body[k:k+size] for k in range(0,len(body),size)]
            for k,part in enumerate(parts):
                last=k==len(parts)-1;flag=(0 if last else 0x40)|(0x80 if k==0 or lengths!='first' else 0)
                data=(struct.pack('!I',len(body)+(k>0 and lengths=='wrong')) if flag&0x80 else b'')+part
                answer=deliver(bytes([1,request[1] if last else (request[1]+100+k)&255])+struct.pack('!H',6+len(data))+request[4:5]+bytes([request[5]|flag])+data)
                if not last:
                    pieces+=1
                    if lengths=='wrong' and k and answer[0]==2:return {'refused at piece':k+1}
                    assert answer[0]!=2 and answer[3] and len(answer[3])==6,('piece refused',answer[:3],'step',step+1,'piece',k+1)
        else:answer=deliver(request)
        if code==2:
            assert prompts or not answer_prompt,'no prompt'
            assert lengths!='wrong','a contradictory length was accepted';assert answer[0]==1 and answer[4]==keys[17]+keys[16],'wrong result or keys';return {'extra pieces':pieces}
        assert code==11 and answer[0]!=2 and answer[3],('authentication failed',code,answer[:3],'step',step+1);packet=answer[3]
    raise AssertionError('exchange did not finish')

def odd_lengths(client,port,config,quirk):
    """Imitate servers that misuse the length flag.

    'missing' sets it on whole messages without adding a length, as old Cisco servers do.
    'zero' acknowledges a fragment with a length of zero."""
    client.config(config);user=config['UserName'];packet=struct.pack('!BBHB',2,0,len(user)+5,1)+user.encode();server=radius.Radius(HOST,port);state=None;changed=0
    for step in range(200):
        code,request,state,keys=server.exchange(packet,state,user)
        if code==11 and request[4]==config['Method'] and not request[5]&0xe0:
            if quirk=='missing' and len(request)>6:request=request[:5]+bytes([request[5]|0x80])+request[6:];changed+=1
            if quirk=='zero' and len(request)==6 and packet[5]&0x40:request=request[:2]+b'\0\x0a'+request[4:5]+bytes([request[5]|0x80])+bytes(4);changed+=1
        answer=client.packet(request)
        if code==2:assert answer[0]==1 and answer[4]==keys[17]+keys[16] and changed,('wrong result or keys',changed);return {'changed messages':changed}
        assert code==11 and answer[0]!=2 and answer[3],('authentication failed',code,answer[:3],'step',step+1,'changed',changed);packet=answer[3]
        # The client answers such a server in kind, with the flag and no length.
        if quirk=='missing' and len(packet)>10 and packet[5]&0x80 and not packet[5]&0x40 and struct.unpack('!I',packet[6:10])[0]>131072:packet=packet[:5]+bytes([packet[5]&0x7f])+packet[6:]
    raise AssertionError('exchange did not finish')

def strict_certificates(directory):
    """RSA certificates that satisfy the 192-bit policy, for servers without elliptic curves."""
    out=pathlib.Path(directory)/'strict';out.mkdir();now=datetime.utcnow();name=lambda text:x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,text)]);authority=None
    for serial,(file,text,usage) in enumerate([('ca','AquaTransport RSA Test CA',None),('server',NAME,ExtendedKeyUsageOID.SERVER_AUTH)]+[(n,'AquaTransport RSA '+n,ExtendedKeyUsageOID.CLIENT_AUTH) for n in ('client','client2','client-untrusted')],1):
        key=rsa.generate_private_key(public_exponent=65537,key_size=3072);signer,issuer=authority or (key,name(text))
        builder=(x509.CertificateBuilder().subject_name(name(text)).issuer_name(issuer).public_key(key.public_key()).serial_number(serial).not_valid_before(now-timedelta(days=1))
            .not_valid_after(now+timedelta(days=2)).add_extension(x509.BasicConstraints(not usage,None),True))
        if usage:builder=builder.add_extension(x509.ExtendedKeyUsage([usage]),False).add_extension(x509.SubjectAlternativeName([x509.DNSName(NAME)]),False)
        certificate=builder.sign(signer,hashes.SHA384());authority=authority or (key,certificate.subject)
        (out/(file+'.pem')).write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
        (out/(file+'.key')).write_bytes(key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.TraditionalOpenSSL,serialization.NoEncryption()))
        if usage==ExtendedKeyUsageOID.CLIENT_AUTH:subprocess.run(['openssl','pkcs12','-export','-inkey',str(out/(file+'.key')),'-in',str(out/(file+'.pem')),'-certfile',str(out/'ca.pem'),'-name',file,'-passout','pass:aquatransport-test','-out',str(out/(file+'.p12'))],check=True,stderr=subprocess.DEVNULL)
    # RFC 3526 group 15, 3072 bits.
    prime=('FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B'
        '0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB9ED529077096966D670C354E4ABC9804F1746C08'
        'CA18217C32905E462E36CE3BE39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF6955817183995497CEA956AE515D2261898FA051015728E5A8AAAC42DAD33170D04507A33A85521ABDF1CBA64ECFB850458DBEF0A'
        '8AEA71575D060C7DB3970F85A6E1E4C7ABF5AE8CDB0933D71E8C94E04A25619DCEE3D2261AD2EE6BF12FFA06D98A0864D87602733EC86A64521F2B18177B200CBBE117577A615D6C770988C0BAD946E208E24FA074E5AB3143DB5BFC'
        'E0FD108E4B82D120A93AD2CAFFFFFFFFFFFFFFFF')
    (out/'dh.pem').write_bytes(dh.DHParameterNumbers(int(prime,16),2).parameters().parameter_bytes(serialization.Encoding.PEM,serialization.ParameterFormat.PKCS3));return out

def main():
    parser=argparse.ArgumentParser();parser.add_argument('--arch',default='x86_64');parser.add_argument('--only')
    parser.add_argument('--hostapd',default=str(ROOT/'build/wifi-reference/hostapd-2.11/hostapd/hostapd'))
    parser.add_argument('--teap-hostapd',default=str(ROOT/'build/wifi-reference/hostapd-2.12.1/hostapd/hostapd'))
    parser.add_argument('--engine',default=str(ROOT/'build/stage/usr/share/aquatransport/aquatransport_engine.dylib'))
    args=parser.parse_args();failures=[];passed=0
    directory=tempfile.TemporaryDirectory(prefix='eap-compatibility-');servers=Servers(directory.name,args.hostapd,args.teap_hostapd)
    base={'UserName':'aq-test','UserPassword':'aq-test-password','TLSTrustedServerNames':[NAME]}
    def check(name,action,certs=MATRIX/'certs'):
        nonlocal passed
        if args.only and args.only not in name:return
        client=radius.Client(args.arch,certs,args.engine)
        try:result=action(client);passed+=1;print('PASS',args.arch,name,result,flush=True)
        except (AssertionError,RuntimeError,socket.timeout) as error:failures.append(name);print('FAIL',args.arch,name,repr(error)[:220],flush=True)
        finally:
            try:client.close()
            except AssertionError as error:failures.append(name+' (client exit)');print('FAIL',args.arch,name,'client exit',error,flush=True)
    def simple(port,config,expected=True):return lambda client:radius.run(client,HOST,port,dict(base,**config),expected=expected,duplicates=True)
    try:
        fast={'Method':43,'EAPFASTUsePAC':True,'EAPFASTProvisionPAC':True,'EAPFASTProvisionPACAnonymously':False,'AcceptEAPTypes':[26]}
        fast12=servers.start('FAST',TLS12);fast13=servers.start('FAST',TLS13)
        def provision(client):
            first=radius.run(client,HOST,fast12,dict(base,ResetPACs=True,**fast),duplicates=True);assert first['pac_provisioned'],'no PAC was provisioned'
            again=radius.run(client,HOST,fast12,dict(base,**fast));assert again['resumed'],'the PAC was not used';return again
        check('FAST authenticated PAC provisioning',provision)

        # The inner method is listed only in InnerAcceptEAPTypes, as eapolclient expects.
        certificate={'UserName':'aq-tls','ClientCertificate':True,'TLSCertificateIsRequired':True}
        for label,tls in [('TLS 1.2',TLS12),('TLS 1.3',TLS13)]:
            peap=servers.start('PEAP',tls)
            check('PEAP inner TLS from InnerAcceptEAPTypes, '+label,simple(peap,dict(certificate,Method=25,AcceptEAPTypes=[25],InnerAcceptEAPTypes=[13])))
            check('PEAP inner PWD from InnerAcceptEAPTypes, '+label,simple(peap,{'Method':25,'UserName':'aq-pwd','AcceptEAPTypes':[25],'InnerAcceptEAPTypes':[52]}))
            check('PEAP inner TLS listed as an outer type, '+label,simple(peap,dict(certificate,Method=25,AcceptEAPTypes=[25,13])))
            check('PEAP inner TLS not allowed, '+label,simple(peap,dict(certificate,Method=25,AcceptEAPTypes=[25],InnerAcceptEAPTypes=[26]),False))
        for label,port in [('TLS 1.2',fast12),('TLS 1.3',fast13)]:
            for inner,user in [(52,{'UserName':'aq-pwd'}),(13,certificate)]:
                check('FAST inner %d from InnerAcceptEAPTypes, %s'%(inner,label),simple(port,dict(user,Method=43,EAPFASTUsePAC=False,AcceptEAPTypes=[43],InnerAcceptEAPTypes=[inner])))

        machine={'TEAPMachineUserName':'aq-machine','TEAPMachinePassword':'aq-machine-password'}
        for label,tls in [('TLS 1.2',TLS12),('TLS 1.3',TLS13)]:
            user_only={'Method':55,'TEAPIdentityType':1,'TEAPInnerEAPTypes':[26]}
            prefers_machine=servers.start('TEAP',tls,eap_teap_auth=0,eap_teap_id=4);both=servers.start('TEAP',tls,eap_teap_auth=0,eap_teap_id=5)
            check('TEAP user answers a machine request, '+label,simple(prefers_machine,user_only))
            check('TEAP machine answers a machine request, '+label,simple(prefers_machine,dict(user_only,**machine)))
            check('TEAP server requiring both refuses a user alone, '+label,simple(both,user_only,False))
            check('TEAP server requiring both accepts both, '+label,simple(both,dict(user_only,**machine)))

        for label,port in [('TLS 1.2',fast12),('TLS 1.3',fast13)]:
            plain={'Method':43,'UserName':'aq-no-inner','EAPFASTUsePAC':False,'AcceptEAPTypes':[26]}
            def without_inner(client):
                first=radius.run(client,HOST,port,dict(base,**plain),duplicates=True);assert first['crypto_binding'],'the tunnel was not bound'
                again=radius.run(client,HOST,port,dict(base,**plain),duplicates=True);assert again['resumed'] and again['crypto_binding'],'the session was not resumed';return again
            check('FAST without an inner method, '+label,without_inner)
            check('FAST without an inner method, no password needed, '+label,simple(port,dict(plain,NoPassword=True)))
            check('FAST without an inner method, wrong server, '+label,simple(port,dict(plain,TLSTrustedServerNames=['wrong.invalid']),False))
        anonymous=dict(fast,ResetPACs=True,EAPFASTProvisionPACAnonymously=True)
        check('FAST with an inner method, anonymous tunnel accepted',simple(fast12,anonymous))
        check('FAST without an inner method, anonymous tunnel refused',simple(fast12,dict(anonymous,UserName='aq-no-inner'),False))

        pem,key,der=long_lived_server(directory.name);approved={'NoAnchor':True,'TLSUserTrustProceedCertificateChain':[der]}
        for method,extra in [('PEAP',{'Method':25,'AcceptEAPTypes':[26]}),('TTLS',{'Method':21,'TTLSInnerAuthentication':'PAP'})]:
            port=servers.start(method,TLS13,certificate=pem,key=key,status=None)
            check(method+' approved certificate valid past 2038',simple(port,dict(extra,**approved)))
            check(method+' unapproved certificate valid past 2038',simple(port,dict(extra,NoAnchor=True),False))
        port=servers.start('PEAP',TLS13,status=long_lived_status(directory.name))
        check('PEAP certificate status valid past 2038',simple(port,{'Method':25,'AcceptEAPTypes':[26]}))

        # A server's certificate status is optional. Only an authentic revocation refuses it.
        statuses=[('no status',None,True),('expired status',MATRIX/'ocsp/expired.der',True),('badly signed status',MATRIX/'ocsp/bad-signature.der',True),
            ('unknown status',MATRIX/'ocsp/unknown.der',True),('revoked',MATRIX/'ocsp/revoked.der',False)]
        methods=[('TLS',{'Method':13}),('PEAP',{'Method':25,'AcceptEAPTypes':[26]}),('TTLS',{'Method':21,'TTLSInnerAuthentication':'PAP'}),
            ('FAST',{'Method':43,'EAPFASTUsePAC':False,'AcceptEAPTypes':[26]}),('TEAP',{'Method':55,'TEAPIdentityType':1,'TEAPInnerEAPTypes':[26]})]
        for method,config in methods:
            options=dict(eap_teap_auth=0,eap_teap_id=1) if method=='TEAP' else {}
            for label,status,accepted in statuses:
                port=servers.start(method,TLS13,status=status,**options)
                if not accepted:check(method+' certificate '+label+' is refused',simple(port,config,False));continue
                def connect(client):
                    radius.run(client,HOST,port,dict(base,**config),duplicates=True);again=radius.run(client,HOST,port,dict(base,**config))
                    assert again['resumed'],'the session was not resumed';return again
                check(method+' certificate with '+label,connect)
            port=servers.start(method,TLS13,status=None,**options)
            check(method+' wrong server without status',simple(port,dict(config,TLSTrustedServerNames=['wrong.invalid']),False))
            check(method+' untrusted authority without status',simple(port,dict(config,NoAnchor=True),False))
        chain=[subprocess.check_output(['openssl','x509','-in',str(MATRIX/'certs'/name),'-outform','DER']) for name in ('server.pem','ca.pem')]
        approved={'Method':25,'AcceptEAPTypes':[26],'NoAnchor':True,'TLSUserTrustProceedCertificateChain':chain}
        check('PEAP approved chain without status',simple(servers.start('PEAP',TLS13,status=None),approved))
        check('PEAP approved chain reported as revoked is refused',simple(servers.start('PEAP',TLS13,status=MATRIX/'ocsp/revoked.der'),approved,False))

        for label,tls in [('TLS 1.2',TLS12),('TLS 1.3',TLS13)]:
            for method,config in methods:
                port=servers.start(method,tls,**(dict(eap_teap_auth=0,eap_teap_id=1) if method=='TEAP' else {}))
                check(method+' re-authentication, '+label,lambda client:authenticate_again(client,port,dict(base,**config)))
                port=servers.start(method,tls,tls_session_lifetime=0,**(dict(eap_teap_auth=0,eap_teap_id=1) if method=='TEAP' else {}))
                check(method+' full re-authentication, '+label,lambda client:authenticate_again(client,port,dict(base,**config),full=True))
            # PEAP version 0 binds the tunnel and the inner method together.
            for inner,config in [('password',dict(base,Method=25,AcceptEAPTypes=[26])),('certificate',dict(base,**dict(certificate,Method=25,AcceptEAPTypes=[25],InnerAcceptEAPTypes=[13])))]:
                for kind,lifetime in [('resumed',3600),('full',0)]:
                    port=servers.start('PEAP',tls,outer=' [ver=0]',tls_session_lifetime=lifetime)
                    check('PEAP bound %s re-authentication with a %s, %s'%(kind,inner,label),lambda client:authenticate_again(client,port,config,full=not lifetime,bound=True))

        tunnels=[('PEAP',25,dict(certificate,AcceptEAPTypes=[13])),('TTLS',21,dict(certificate,TTLSInnerAuthentication='EAP',TTLSInnerEAPTypes=[13])),
            ('FAST',43,dict(certificate,EAPFASTUsePAC=False,AcceptEAPTypes=[13])),('TEAP',55,dict(certificate,UserName='aq-user-tls',TEAPIdentityType=1,TEAPInnerEAPTypes=[13])),
            ('TLS',13,dict(certificate,UserName='aq-test'))]
        for label,tls in [('TLS 1.2',TLS12),('TLS 1.3',TLS13)]:
            for method,number,extra in tunnels:
                options=dict(eap_teap_auth=0,eap_teap_id=1) if method=='TEAP' else {}
                port=servers.start(method,tls,**options);config=dict(base,Method=number,TestMTU=300)
                config.update(extra)
                def restarts(client):
                    count=0
                    while True:
                        # A fresh cache scope keeps every attempt a full handshake.
                        if restart_while_sending(client,port,dict(config,TestFreshSession=count+1),count+1) is None:break
                        count+=1
                    assert count,'the client never sent a partial flight';return {'restart points':count}
                check(method+' server restart while the client is sending, '+label,restarts)

        for label,tls in [('TLS 1.2',TLS12),('TLS 1.3',TLS13)]:
            for method,number,extra in tunnels:
                port=servers.start(method,tls,fragment_size=1200,**(dict(eap_teap_auth=0,eap_teap_id=1) if method=='TEAP' else {}));config=dict(base,Method=number);config.update(extra)
                for lengths,title in [('first','on the first piece'),('all','on every piece')]:
                    check(method+' message length '+title+', '+label,lambda client:split_messages(client,port,config,lengths))
                if label=='TLS 1.3' and method!='TLS':check(method+' contradictory message length refused',lambda client:split_messages(client,port,config,'wrong'))

        strict=strict_certificates(directory.name);tls={'Method':13,'UserName':'aq-test'}
        for suite,group,allowed in [('ECDHE-RSA-AES256-GCM-SHA384','3072',True),('DHE-RSA-AES256-GCM-SHA384','3072',True),('DHE-RSA-AES256-GCM-SHA384','2048',False)]:
            port=servers.start('TLS',TLS12,certificate=strict/'server.pem',key=strict/'server.key',status=None,ca_cert=strict/'ca.pem',openssl_ciphers=suite,openssl_ecdh_curves='P-384',dh_file=strict/'dh.pem' if group=='3072' else MATRIX/'servers/dh.pem')
            def reconnect(client):
                if allowed:radius.run(client,HOST,port,dict(base,TLSRequire192BitSecurity=True,**tls));again=radius.run(client,HOST,port,dict(base,TLSRequire192BitSecurity=True,**tls));assert again['resumed'],'the session was not resumed';return again
                # A session from a connection without the policy must not satisfy it.
                radius.run(client,HOST,port,dict(base,**tls));assert radius.run(client,HOST,port,dict(base,**tls))['resumed'];return radius.run(client,HOST,port,dict(base,TLSRequire192BitSecurity=True,**tls),expected=False)
            check('192-bit policy, %s-bit %s '%(group,suite)+('reconnect' if allowed else 'refused'),reconnect,strict)

        port=servers.start('TLS',TLS12,certificate=strict/'server.pem',key=strict/'server.key',status=None,ca_cert=strict/'ca.pem',openssl_ecdh_curves='P-384',openssl_ciphers='ECDHE-RSA-AES256-GCM-SHA384')
        for value in ('TLSv1.3',1.3):check('192-bit policy with an invalid minimum version %r is refused'%value,simple(port,dict(tls,TLSRequire192BitSecurity=True,TLSMinimumVersion=value),False),strict)

        port=servers.start('TLS','[ENABLE-TLSv1.0][DISABLE-TLSv1.1][DISABLE-TLSv1.2][DISABLE-TLSv1.3]',openssl_ciphers='AES128-SHA:@SECLEVEL=0')
        def apple_tls(client):
            """A connection handed to Apple's TLS is not held to the certificate policies."""
            flags=MATRIX/'runtime/flags.txt';original=flags.read_bytes()
            radius.run(client,HOST,port,dict(base,TLSRequire192BitSecurity=True,**tls),expected=False)
            try:
                flags.write_bytes(original+b'\ndisable-mtls\n');time.sleep(2)
                for policy in ({},{'TLSRequire192BitSecurity':True},{'TLSRequireSuiteB128BitSecurity':True}):radius.run(client,HOST,port,dict(base,**tls,**policy))
            finally:flags.write_bytes(original)
            return {'policies':3}
        check("certificate policies with Apple's TLS",apple_tls)

        for suite in ['AES128-SHA','AES256-SHA','AES256-SHA256','DHE-RSA-AES128-SHA','DHE-RSA-AES256-SHA','DHE-RSA-AES256-SHA256','ECDHE-RSA-AES256-SHA']:
            port=servers.start('FAST',TLS12,openssl_ciphers=suite+':@SECLEVEL=0',environment={'AQ_FAST_CIPHERS':'1'})
            def fast_suite(client):
                result=radius.run(client,HOST,port,dict(base,ResetPACs=True,**fast));assert result['pac_provisioned'],'no PAC was provisioned'
                again=radius.run(client,HOST,port,dict(base,**fast));assert again['resumed'],'the PAC was not used';return again
            check('FAST server allowing only '+suite,fast_suite)

        for label,tls in [('TLS 1.2',TLS12),('TLS 1.3',TLS13)]:
            for position in ('1','2'):
                port=servers.start('TTLS',tls,environment={'AQ_NOTIFY':position});check('TTLS notification before inner request %s, %s'%(position,label),simple(port,{'Method':21,'TTLSInnerAuthentication':'EAP','TTLSInnerEAPTypes':[26]}))

        hlr=servers.start_hlr()
        for name,number,prefix in [('AKA',23,'0'),("AKA'",50,'6')]:
            real=prefix+'001010123456789';sim={'UserName':real,'EAPSIMMilenage':MILENAGE,'NoPassword':True}
            for skip in ({'AQ_SKIP_ID':'1'},{}):
                asks='' if skip else ', server asks for the identity'
                for method,number_outer,extra in [('TTLS',21,{'TTLSInnerAuthentication':'EAP','TTLSInnerEAPTypes':[number]}),('PEAP',25,{'AcceptEAPTypes':[25],'InnerAcceptEAPTypes':[number]}),('TEAP',55,{'TEAPIdentityType':1,'TEAPInnerEAPTypes':[number]})]:
                    users='* %s\n'%method+SIM_USERS;servers.binaries[method]=args.teap_hostapd
                    port=servers.start(method,TLS12,environment=skip,users=users,eap_sim_db=hlr,**(dict(eap_teap_auth=0,eap_teap_id=1) if method=='TEAP' else {}))
                    for outer in (None,'anonymous@example.org'):
                        config=dict(sim,Method=number_outer,**extra);config.update({'OuterIdentity':outer} if outer else {})
                        check('%s inside %s, %s%s'%(name,method,'outer name' if outer else 'no outer name',asks),simple(port,config))
                # The native client sends OuterIdentity only when every accepted type is a tunnel or a SIM method.
                port=servers.start('SIM',TLS12,environment=skip,users=SIM_USERS.replace(' [2]','')+'"anonymous@example.org" '+name+'\n',eap_sim_db=hlr)
                if not skip and name=='AKA':
                    for method,number_outer,extra in [('TTLS',21,{'TTLSInnerAuthentication':'EAP','TTLSInnerEAPTypes':[23]}),('PEAP',25,{'AcceptEAPTypes':[25],'InnerAcceptEAPTypes':[23]})]:
                        refuses=servers.start(method,TLS12,users='* %s\n'%method+SIM_USERS,eap_sim_db=hlr)
                        def unknown(client):
                            result=radius.run(client,HOST,refuses,dict(sim,Method=number_outer,UserName='0001010999999999',**extra),expected=False);assert result['status']!=1,('an accepted PIN would be discarded',result);return result
                        check('unknown subscriber inside %s keeps the PIN'%method,unknown)
                        def cut_off(client):
                            # The server ends the login once the SIM has answered its challenge.
                            config=dict(sim,Method=number_outer,TestFreshSession=1,**extra);rounds=radius.run(client,HOST,refuses,config)['rounds']
                            client.config(dict(config,TestFreshSession=2));server=radius.Radius(HOST,refuses);state=None;packet=struct.pack('!BBHB',2,0,len(real)+5,1)+real.encode()
                            for step in range(rounds-1):code,request,state,keys=server.exchange(packet,state,real);answer=client.packet(request);packet=answer[3]
                            answer=client.packet(bytes([4,request[1],0,4]));assert answer[0]==2 and answer[1]!=1,('an accepted PIN would be discarded',answer[:3]);return {'status':answer[1]}
                        check('refused SIM inside %s keeps the PIN'%method,cut_off)
                check('%s with the real name sent%s'%(name,asks),simple(port,dict(sim,Method=number,AcceptEAPTypes=[number,13],OuterIdentity='anonymous@example.org')))
                # An outer name that does not fit in RADIUS is not sent.
                check('%s with an outer name that is too long%s'%(name,asks),simple(port,dict(sim,Method=number,AcceptEAPTypes=[number],OuterIdentity='a'*254)))
                if not skip:check('%s with the outer name sent%s'%(name,asks),lambda client:radius.run(client,HOST,port,dict(base,Method=number,AcceptEAPTypes=[number],OuterIdentity='anonymous@example.org',**sim),duplicates=True,wire_identity='anonymous@example.org'))
        servers.binaries.pop('TTLS',None);servers.binaries.pop('PEAP',None)

        for name,number,secret in METHODS:
            port=servers.start(name,TLS12,users='"aq-method" %s %s\n'%(name,secret))
            check('%s ignores stray messages'%name,lambda client:stray_messages(client,port,dict(base,Method=number,UserName='aq-method',**({} if secret[0]=='"' else {'EAPSharedSecret':bytes.fromhex(secret)}))))
        for name,number,secret in METHODS:
            port=servers.start(name,TLS12,users='"aq-method" %s %s\n'%(name,secret))
            for mtu in (1400,) if name=='EKE' else (150,1400):        # EKE cannot split its messages.
                check('%s repeats a lost answer, %d-byte client messages'%(name,mtu),lambda client:repeated_messages(client,port,dict(base,Method=number,UserName='aq-method',TestMTU=mtu,**({} if secret[0]=='"' else {'EAPSharedSecret':bytes.fromhex(secret)}))))
            if name not in ('IKEV2','PWD'):continue
            def every_size(client):
                """Every position of the client's fragment boundaries."""
                failed=[]
                for mtu in range(100,401):
                    try:radius.run(client,HOST,port,dict(base,Method=number,UserName='aq-method',TestMTU=mtu,**({} if secret[0]=='"' else {'EAPSharedSecret':bytes.fromhex(secret)})))
                    except AssertionError:failed.append(mtu)
                assert not failed,(len(failed),'of 301 sizes fail, from',failed[0],'to',failed[-1]);return {'sizes':301}
            check('%s with client messages of any size'%name,every_size)
            if name!='IKEV2':continue
            for mtu in (150,1400):
                check('%s ignores stray acknowledgements, %d-byte client messages'%(name,mtu),lambda client:stray_acknowledgements(client,port,dict(base,Method=number,UserName='aq-method',TestMTU=mtu,**({} if secret[0]=='"' else {'EAPSharedSecret':bytes.fromhex(secret)}))))
        def not_the_password(client):
            port=servers.start('PWD',TLS12,users='"aq-method" PWD "aq-test-password"\n',pwd_group=26);config=dict(base,Method=52,UserName='aq-method');first=radius.run(client,HOST,port,config,expected=False)
            client.config(config);second=client.packet(bytes([1,9,0,6,52,0x3f]));assert first['status']!=1 and second[0]==2 and second[1]!=1,('a correct password would be discarded',first['status'],second[:2]);return {'unsupported group':first['status'],'malformed':second[1]}
        check('PWD failure unrelated to the password',not_the_password)
        for number,length in ((46,15),(47,17),(48,16),(51,8)):
            port=servers.start('GPSK',TLS12)
            def wrong_length(client):
                result=client.config({'Method':number,'UserName':'aq-method','UserPassword':'x'*length},allow_failure=True);assert result[1]==0,('the method did not start, so the password is kept',result[1])
                result=client.packet(bytes([1,1,0,8,number,1,0,0]));assert result[0]==2 and result[1]==1,('reported as',result[1]);return {'status':1}
            check('method %d typed key of a wrong length is asked for again'%number,wrong_length)
        for name,number,secret in METHODS:
            if secret[0]=='"':
                port=servers.start(name,TLS12,users='"aq-method" %s %s\n'%(name,secret))
                def asks(client):
                    result=radius.run(client,HOST,port,dict(base,Method=number,UserName='aq-method',UserPassword='incorrect-test-password'),expected=False);assert result['status']==1,('a wrong password must be asked for again',result);return result
                check('%s wrong password is reported as one'%name,asks)
            if secret[0]!='"':
                port=servers.start(name,TLS12,users='"aq-method" %s %s\n'%(name,secret))
                def keeps(client):
                    result=radius.run(client,HOST,port,dict(base,Method=number,UserName='aq-method',EAPSharedSecret=bytes([255])+bytes.fromhex(secret)[1:]),expected=False);assert result['status']!=1,('a prompt cannot replace a shared secret',result);return result
                check('%s wrong shared secret does not prompt'%name,keeps)
            for size in (1400,100):
                if size==100 and name not in ('PWD','IKEV2'):continue
                port=servers.start(name,TLS12,users='"aq-method" %s %s\n'%(name,secret),fragment_size=size,**({'pwd_group':19} if name=='PWD' else {}))
                config=dict(base,Method=number,UserName='aq-method',**({} if secret[0]=='"' else {'EAPSharedSecret':bytes.fromhex(secret)}))
                check('%s restarted at any point, %d-byte server messages'%(name,size),lambda client:restart_anywhere(client,port,config))

        for label,tls in [('TLS 1.2',TLS12),('TLS 1.3',TLS13)]:
            port=servers.start('TTLS',tls);eap={'Method':21,'TTLSInnerAuthentication':'EAP'}
            check('TTLS inner certificate without a password prompt, '+label,simple(port,dict(certificate,TTLSInnerEAPTypes=[13],NoPassword=True,**eap)))
            for inner in (26,6,None):
                def prompted(client):
                    result=radius.run(client,HOST,port,dict(base,NoPassword=True,**dict(eap,**({'TTLSInnerEAPTypes':[inner]} if inner else {}))),duplicates=True,prompt_password='aq-test-password');assert result['prompted'],'no password prompt';return result
                check('TTLS inner password method %s prompts, %s'%(inner or 'by default',label),prompted)
            # The first connection runs the inner method. Later ones resume without it.
            port=servers.start('TEAP',tls,eap_teap_auth=0,eap_teap_id=1,environment={'AQ_TEAP_SKIP_RESUMED':'1'})
            def teap_resumed(client):
                config=dict(base,Method=55,TEAPIdentityType=1,TEAPInnerEAPTypes=[26]);radius.run(client,HOST,port,config)
                again=radius.run(client,HOST,port,config,duplicates=True);assert again['resumed'] and again['crypto_binding'],'the session was not resumed and bound';return again
            check('TEAP resumed without an inner method, '+label,teap_resumed)
            chained=dict(base,Method=55,TEAPIdentityType=1,TEAPInnerEAPTypes=[26],TEAPMachineUserName='aq-machine')
            port=servers.start('TEAP',tls,eap_teap_auth=0,eap_teap_id=5,environment={'AQ_TEAP_EARLY':'1'})
            check('TEAP second stage ended with the keys of the first is refused, '+label,simple(port,dict(chained,TEAPMachinePassword='aq-machine-password'),False))
            check('TEAP server requiring both, machine password missing, '+label,simple(servers.start('TEAP',tls,eap_teap_auth=0,eap_teap_id=5),chained,False))
            check('TEAP server preferring a machine, machine password missing, '+label,simple(servers.start('TEAP',tls,eap_teap_auth=0,eap_teap_id=4),chained))
            port=servers.start('PEAP',tls,environment={'AQ_FAIL_RESUMED':'1'})
            def recovers(client):
                config=dict(base,Method=25,AcceptEAPTypes=[26]);radius.run(client,HOST,port,config);refused=radius.run(client,HOST,port,config,expected=False)
                assert tls==TLS12 or refused['status']!=1,('a password that was not checked would be discarded',refused)
                again=radius.run(client,HOST,port,config);assert not again['resumed'],'the refused session was offered again';return again
            check('PEAP full login after a refused resumption, '+label,recovers)
            # Without a profile the client uses these types, and has only a name and password.
            for method,number,outer,extra in [('PEAP',25,' [ver=0]',{}),('PEAP',25,' [ver=1]',{}),('TTLS',21,'',{'TTLSInnerAuthentication':'EAP'}),('TTLS',21,'',{'TTLSInnerAuthentication':'EAP','TTLSInnerEAPTypes':[13,26]}),('FAST',43,'',{'EAPFASTUsePAC':False}),('TEAP',55,'',{'TEAPIdentityType':1})]:
                port=servers.start(method,tls,outer=outer,**(dict(eap_teap_auth=0,eap_teap_id=1) if method=='TEAP' else {}))
                for offer in ('tls','pwd','md5','gtc'):
                    check('%s%s%s password login when the server offers %s first, %s'%(method,outer,' with inner types' if 'TTLSInnerEAPTypes' in extra else '',offer.upper(),label),simple(port,dict(extra,Method=number,UserName='aq-offer-'+offer,AcceptEAPTypes=[25,21,17,43,13])))
            for method,config in [('TLS',{'Method':13}),('PEAP',{'Method':25,'AcceptEAPTypes':[26]}),('TTLS',{'Method':21,'TTLSInnerAuthentication':'PAP'}),('FAST without an inner method',{'Method':43,'UserName':'aq-no-inner','EAPFASTUsePAC':False,'AcceptEAPTypes':[26]})]:
                port=servers.start(method.split()[0],tls)
                def refused_at_end(client):
                    """The server ends a login just before it would have succeeded."""
                    statuses=[]
                    for attempt in ('full','resumed'):
                        ready=dict(base,TestFreshSession=1 if attempt=='full' else 2,**config)
                        if attempt=='resumed':radius.run(client,HOST,port,ready)
                        rounds=radius.run(client,HOST,port,dict(ready,TestFreshSession=3) if attempt=='full' else ready)['rounds'];client.config(ready)
                        server=radius.Radius(HOST,port);state=None;user=ready['UserName'];packet=struct.pack('!BBHB',2,0,len(user)+5,1)+user.encode()
                        for step in range(rounds-1):code,request,state,keys=server.exchange(packet,state,user);answer=client.packet(request);packet=answer[3]
                        answer=client.packet(bytes([4,request[1],0,4]));assert answer[0]==2,answer[:3];statuses.append(answer[1])
                    assert (statuses[0]==1 or 'without' in method) and statuses[1]!=1,('a full login must ask again and a resumed one must not',statuses);return {'statuses':statuses}
                check(method+' asks again only after a full login, '+label,refused_at_end)
            if tls==TLS12:
                for version in (0,1):
                    port=servers.start('PEAP',tls,outer=' [ver=%d]'%version);check('PEAP version %d server that omits the length, '%version+label,lambda client:odd_lengths(client,port,dict(base,Method=25,AcceptEAPTypes=[26]),'missing'))
            for method,number,extra in tunnels:
                port=servers.start(method,tls,**(dict(eap_teap_auth=0,eap_teap_id=1) if method=='TEAP' else {}));quirky=dict(base,Method=number,TestMTU=300);quirky.update(extra)
                check(method+' fragment acknowledged with a zero length, '+label,lambda client:odd_lengths(client,port,quirky,'zero'))
            for method,config in [('TLS',{'Method':13}),('PEAP',{'Method':25,'AcceptEAPTypes':[26]}),('TTLS',{'Method':21,'TTLSInnerAuthentication':'PAP'}),('FAST',{'Method':43,'EAPFASTUsePAC':False,'AcceptEAPTypes':[26]}),('TEAP',{'Method':55,'TEAPIdentityType':1,'TEAPInnerEAPTypes':[26]})]:
                port=servers.start(method,tls,**(dict(eap_teap_auth=0,eap_teap_id=1) if method=='TEAP' else {}))
                def broken_resumption(client):
                    """The resumed handshake fails, for which the native plugins close the connection."""
                    ready=dict(base,**config);radius.run(client,HOST,port,ready);assert radius.run(client,HOST,port,ready)['resumed'],'no session to break'
                    client.config(ready);server=radius.Radius(HOST,port);state=None;user=ready['UserName'];packet=struct.pack('!BBHB',2,0,len(user)+5,1)+user.encode()
                    for step in range(10):
                        code,request,state,keys=server.exchange(packet,state,user)
                        if len(request)>80:request=request[:-1]+bytes([request[-1]^1])
                        answer=client.packet(request);packet=answer[3]
                        if answer[0]==2:break
                    assert answer[0]==2 and answer[1]!=1,('the handshake should fail, and not as a wrong password',answer[:3]);again=radius.run(client,HOST,port,ready);assert not again['resumed'],'the broken session was offered again';return again
                check(method+' full login after a failed resumption, '+label,broken_resumption)
            for identity in (None,'ec0'):
                port=servers.start('TLS',tls)
                def denied(client):
                    result=radius.run(client,HOST,port,dict({'TestIdentity':identity} if identity else {},Method=13,UserName='aq-test',TLSTrustedServerNames=[NAME],TestDenyKey=True),expected=False)
                    assert result['status']==1001 and result['error']==(1<<32)-9809,('eapolclient offers another identity only for errSSLCrypto',result['status'],result['error']-(1<<32));return result
                check('TLS key that the user denies, %s, %s'%(identity or 'RSA',label),denied)
            port=servers.start('TEAP',tls,eap_teap_auth=0,eap_teap_id=1,environment={'AQ_TEAP_SKIP_RESUMED':'2'});check('TEAP resumed, bound after an identity request, '+label,teap_resumed)
            for version in (0,1):
                port=servers.start('PEAP',tls,outer=' [ver=%d]'%version)
                def forgets(client):
                    config=dict(base,Method=25,AcceptEAPTypes=[26]);radius.run(client,HOST,port,config);rounds=radius.run(client,HOST,port,config)['rounds'];client.config(config)
                    server=radius.Radius(HOST,port);state=None;user=config['UserName'];packet=struct.pack('!BBHB',2,0,len(user)+5,1)+user.encode()
                    for step in range(rounds-1):code,request,state,keys=server.exchange(packet,state,user);packet=client.packet(request)[3]
                    client.packet(bytes([4,request[1],0,4]));again=radius.run(client,HOST,port,config);assert not again['resumed'],'the refused session was offered again';return again
                check('PEAP version %d refused at the end of a resumed login, '%version+label,forgets)
            # One answer to a prompt is enough, whatever the server sends afterwards.
            for method,number,extra in [('TTLS',21,{'TTLSInnerAuthentication':'PAP'}),('TTLS',21,{'TTLSInnerAuthentication':'CHAP'}),('TTLS',21,{'TTLSInnerAuthentication':'MSCHAP'}),('TTLS',21,{'TTLSInnerAuthentication':'MSCHAPv2'}),('TTLS',21,{'TTLSInnerAuthentication':'EAP'}),
                    ('PEAP',25,{'AcceptEAPTypes':[26]}),('PEAP',25,{'UserName':'aq-gtc','AcceptEAPTypes':[6]}),('PEAP',25,{'UserName':'aq-pwd','AcceptEAPTypes':[25],'InnerAcceptEAPTypes':[52]}),('FAST',43,{'EAPFASTUsePAC':False,'AcceptEAPTypes':[26]}),('FAST',43,{'UserName':'aq-pwd','EAPFASTUsePAC':False,'AcceptEAPTypes':[43],'InnerAcceptEAPTypes':[52]}),
                    ('TEAP',55,{'TEAPIdentityType':1,'TEAPInnerEAPTypes':[26]}),('TEAP',55,{'UserName':'aq-gtc','TEAPIdentityType':1,'TEAPInnerEAPTypes':[6]}),('TEAP',55,{'UserName':'aq-pwd','TEAPIdentityType':1,'TEAPInnerEAPTypes':[52]}),('PWD',52,{'UserName':'aq-pwd'})]:
                for size in (1400,300):
                    port=servers.start(method,tls,fragment_size=size,users=USERS.replace('"aq-test" MSCHAPV2,GTC,TTLS-PAP','"aq-test" MSCHAPV2,GTC,TTLS-PAP,TTLS-CHAP,TTLS-MSCHAP,TTLS-MSCHAPV2') .join(['* %s\n'%method,'']) if method!='PWD' else '"aq-pwd" PWD "aq-test-password"\n',**(dict(eap_teap_auth=0,eap_teap_id=1) if method=='TEAP' else {}))
                    config=dict(base,Method=number,NoPassword=True);config.update(extra)
                    inner=extra.get('TTLSInnerAuthentication') or (extra.get('InnerAcceptEAPTypes') or extra.get('TEAPInnerEAPTypes') or extra.get('AcceptEAPTypes') or ['itself'])[0]
                    def one_prompt(client):
                        result=radius.run(client,HOST,port,config,duplicates=True,prompt_password='aq-test-password');assert result['prompted'],'no prompt';return result
                    check('%s one prompt for %s, %d-byte server messages, %s'%(method,inner,size,label),one_prompt)
                def split_prompt(client):return split_messages(client,port,config,'first','aq-test-password')
                if method!='PWD':check('%s one prompt for %s, messages in pieces, %s'%(method,inner,label),split_prompt)
            # A stage that prompts arrives together with the binding of the stage before it.
            for user,kind in (('aq-twice','MSCHAPv2'),('aq-twice-pwd','PWD')):
                port=servers.start('TEAP',tls,eap_teap_auth=0,eap_teap_id=1,environment={'AQ_TEAP_TWICE':'2'})
                def bound_prompt(client):
                    result=radius.run(client,HOST,port,dict(certificate,Method=55,UserName=user,TLSTrustedServerNames=[NAME],TEAPIdentityType=1,TEAPInnerEAPTypes=[13,26,52],NoPassword=True),duplicates=True,prompt_password='aq-test-password');assert result['prompted'],'no prompt';return result
                check('TEAP prompt for %s in the message that binds the stage before, %s'%(kind,label),bound_prompt)
            port=servers.start('TEAP',tls,eap_teap_auth=0,eap_teap_id=5)
            for first,machine in [('password',{'TEAPInnerEAPTypes':[26]}),('PWD',{'TEAPInnerEAPTypes':[52],'UserName':'aq-pwd'})]:
                def chained_prompt(client):
                    result=radius.run(client,HOST,port,dict(base,Method=55,TEAPIdentityType=1,NoPassword=True,**dict({'TEAPMachineUserName':'aq-machine-pwd' if first=='PWD' else 'aq-machine','TEAPMachinePassword':'aq-machine-password'},**machine)),duplicates=True,prompt_password='aq-test-password');assert result['prompted'],'no prompt';return result
                check('TEAP user prompt before a machine login, %s, %s'%(first,label),chained_prompt)
                # Here the machine is the primary role, whose password is typed after the user stage.
                def second_prompt(client):
                    config=dict(Method=55,TLSTrustedServerNames=[NAME],TEAPIdentityType=2,NoPassword=True,UserName='aq-machine-pwd' if first=='PWD' else 'aq-machine',TEAPUserName='aq-pwd' if first=='PWD' else 'aq-test',TEAPUserPassword='aq-test-password',TEAPInnerEAPTypes=machine['TEAPInnerEAPTypes'])
                    result=radius.run(client,HOST,port,config,duplicates=True,prompt_password='aq-machine-password');assert result['prompted'],'no prompt';return result
                check('TEAP machine prompt after a user login, %s, %s'%(first,label),second_prompt)
                def mixed_prompt(client):
                    """One stage runs a method of ours and the other a native one that prompts."""
                    config=dict(Method=55,TLSTrustedServerNames=[NAME],TEAPIdentityType=2,NoPassword=True,UserName='aq-machine' if first=='PWD' else 'aq-machine-pwd',TEAPUserName='aq-pwd' if first=='PWD' else 'aq-test',TEAPUserPassword='aq-test-password',TEAPInnerEAPTypes=[26,52])
                    result=radius.run(client,HOST,port,config,duplicates=True,prompt_password='aq-machine-password');assert result['prompted'],'no prompt';return result
                check('TEAP machine prompt after a user login with another method, %s, %s'%(first,label),mixed_prompt)
            port=servers.start('TTLS',tls)
            def passwordless(client):
                config=dict(certificate,Method=21,TTLSInnerAuthentication='EAP',TTLSInnerEAPTypes=[13],NoPassword=True,TLSTrustedServerNames=[NAME]);radius.run(client,HOST,port,config)
                again=radius.run(client,HOST,port,config);assert again['resumed'],'the session was not resumed';return again
            check('TTLS inner certificate without a password, reconnect, '+label,passwordless)
            # eapolclient forgets a wrong password, and asks for another, only on status 1.
            wrong=dict(base,UserPassword='incorrect-test-password')
            for method,config in [('PEAP',{'Method':25,'AcceptEAPTypes':[26]}),('PEAP',{'Method':25,'UserName':'aq-pwd','AcceptEAPTypes':[25],'InnerAcceptEAPTypes':[52]}),
                ('TTLS',{'Method':21,'TTLSInnerAuthentication':'EAP','TTLSInnerEAPTypes':[26]}),('TTLS',{'Method':21,'UserName':'aq-pwd','TTLSInnerAuthentication':'EAP','TTLSInnerEAPTypes':[52]}),
                ('FAST',{'Method':43,'EAPFASTUsePAC':False,'AcceptEAPTypes':[26]}),('FAST',{'Method':43,'UserName':'aq-pwd','EAPFASTUsePAC':False,'AcceptEAPTypes':[43],'InnerAcceptEAPTypes':[52]}),
                ('TEAP',{'Method':55,'TEAPIdentityType':1,'TEAPInnerEAPTypes':[26]}),('TEAP',{'Method':55,'UserName':'aq-gtc','TEAPIdentityType':1,'TEAPInnerEAPTypes':[6]}),
                ('TEAP',{'Method':55,'UserName':'aq-pwd','TEAPIdentityType':1,'TEAPInnerEAPTypes':[52]}),('TEAP basic',{'Method':55,'TEAPIdentityType':1})]:
                port=servers.start(method.split()[0],tls,**(dict(eap_teap_auth=int('basic' in method),eap_teap_id=1) if 'TEAP' in method else {}))
                def asks_again(client):
                    result=radius.run(client,HOST,port,dict(wrong,**config),expected=False);assert (result['status'],result['error'])==(1,0),('reported as',result['status'],result['error']);return result
                inner=(config.get('InnerAcceptEAPTypes') or config.get('TTLSInnerEAPTypes') or config.get('TEAPInnerEAPTypes') or config.get('AcceptEAPTypes') or ['password'])[0]
                check('%s wrong password for %s is reported as one, %s'%(method,inner,label),asks_again)

            # Only the primary login can prompt, so no other may ask for or discard its password.
            fingerprint=hashlib.sha256(subprocess.check_output(['openssl','x509','-in',str(MATRIX/'certs/client2.pem'),'-outform','DER'])).digest()
            both=servers.start('TEAP',tls,eap_teap_auth=0,eap_teap_id=5)
            for types in ([26,13],None):
                check('TEAP machine with only a certificate declines a password, types %s, %s'%(types or 'by default',label),simple(both,dict({'TEAPInnerEAPTypes':types} if types else {},Method=55,TEAPIdentityType=1,TEAPMachineUserName='aq-machine-either',TEAPMachineCertificateSHA256=fingerprint)))
            def keeps_password(config):
                def action(client):
                    result=radius.run(client,HOST,both,dict(base,Method=55,TEAPIdentityType=1,TEAPInnerEAPTypes=[26],**config),expected=False);assert result['status'] not in (0,1),('the user password would be discarded',result);return result
                return action
            check('TEAP refused machine password keeps the user password, '+label,keeps_password({'TEAPMachineUserName':'aq-machine','TEAPMachinePassword':'incorrect-test-password'}))
            check('TEAP server requiring both keeps the user password, '+label,keeps_password({}))
            port=servers.start('TEAP',tls,eap_teap_auth=0,eap_teap_id=1,environment={'AQ_TEAP_BIND_FIRST':'1'});first=dict(base,Method=55,TEAPIdentityType=1,TEAPInnerEAPTypes=[26],TEAPAllowUnauthenticatedClient=True)
            check('TEAP tunnel bound before the inner method, '+label,simple(port,first))
            def still_asks(client):
                result=radius.run(client,HOST,port,dict(first,UserPassword='incorrect-test-password'),expected=False);assert (result['status'],result['error'])==(1,0),('reported as',result['status'],result['error']);return result
            check('TEAP wrong password after the tunnel was bound is reported as one, '+label,still_asks)
            check('TEAP machine with a shared secret for PWD, '+label,simple(both,{'Method':55,'TEAPIdentityType':1,'TEAPInnerEAPTypes':[26,52],'TEAPMachineUserName':'aq-machine-pwd','TEAPMachineSharedSecret':b'aq-machine-password'}))
            port=servers.start('TTLS',tls);check('TTLS inner PWD with a shared secret does not prompt, '+label,simple(port,{'Method':21,'UserName':'aq-pwd','TTLSInnerAuthentication':'EAP','TTLSInnerEAPTypes':[52],'EAPSharedSecret':b'aq-test-password','NoPassword':True}))
            port=servers.start('TEAP',tls,eap_teap_auth=0,eap_teap_id=1,environment={'AQ_TEAP_SKIP_RESUMED':'1'})
            def emsk_resumed(client):
                config=dict(certificate,Method=55,UserName='aq-user-tls',TEAPIdentityType=1,TEAPInnerEAPTypes=[13],TEAPRequireEMSK=True,TLSTrustedServerNames=[NAME]);radius.run(client,HOST,port,config)
                again=radius.run(client,HOST,port,config);assert again['resumed'],'the session was not resumed';return again
            check('TEAP requiring EMSK, resumed without an inner method, '+label,emsk_resumed)
            port=servers.start('TEAP',tls,eap_teap_auth=0,eap_teap_id=1,environment={'AQ_TEAP_TWICE':'1'});twice=dict(certificate,Method=55,UserName='aq-twice',TEAPIdentityType=1,TEAPInnerEAPTypes=[13,26])
            check('TEAP certificate and password for one identity, '+label,simple(port,twice))
            def second_refused(client):
                result=radius.run(client,HOST,port,dict(twice,UserPassword='incorrect-test-password',TLSTrustedServerNames=[NAME]),expected=False);assert (result['status'],result['error'])==(1,0),('reported as',result['status'],result['error']);return result
            check('TEAP wrong password after a certificate is reported as one, '+label,second_refused)
            # The server knows this name only with the other certificate.
            def pinned_refused(client):
                result=radius.run(client,HOST,both_pinned,{'Method':55,'UserName':'aq-machine-tls','UserPassword':'aq-test-password','TLSTrustedServerNames':[NAME],'TEAPIdentityType':1,'TEAPInnerEAPTypes':[13,26],'TEAPUserCertificateSHA256':hashlib.sha256(subprocess.check_output(['openssl','x509','-in',str(MATRIX/'certs/client.pem'),'-outform','DER'])).digest()},expected=False)
                assert result['status']!=1,('a prompt cannot replace a pinned certificate',result);return result
            both_pinned=servers.start('TEAP',tls,eap_teap_auth=0,eap_teap_id=1);check('TEAP refused pinned certificate does not prompt, '+label,pinned_refused)
            def secret_refused(config,port):
                def action(client):
                    result=radius.run(client,HOST,port,dict(config,TLSTrustedServerNames=[NAME]),expected=False);assert result['status']!=1,('a prompt cannot replace a shared secret',result);return result
                return action
            port=servers.start('TEAP',tls,eap_teap_auth=0,eap_teap_id=1);check('TEAP wrong shared secret does not prompt, '+label,secret_refused({'Method':55,'UserName':'aq-pwd','TEAPIdentityType':1,'TEAPInnerEAPTypes':[52],'EAPSharedSecret':b'incorrect-secret'},port))
            # The outer handshake offers the certificate that the role names by fingerprint.
            port=servers.start('TEAP',tls,eap_teap_auth=2,eap_teap_id=0);pinned={'Method':55,'UserName':'aq-test','TEAPIdentityType':1,'TEAPOuterClientCertificate':True,'TEAPAllowOuterCertificateOnly':True,'TEAPUserCertificateSHA256':hashlib.sha256(subprocess.check_output(['openssl','x509','-in',str(MATRIX/'certs/client.pem'),'-outform','DER'])).digest()}
            check('TEAP outer certificate named by fingerprint, '+label,simple(port,pinned))
            check('TEAP outer certificate named by fingerprint, with another supplied, '+label,simple(port,dict(pinned,ClientCertificate=True,TestIdentity=True)))
            missing={'Method':55,'TEAPIdentityType':1,'TEAPInnerEAPTypes':[26],'TEAPOuterClientCertificate':True,'TEAPUserCertificateSHA256':bytes(32)}
            def announces(client):
                """The first TEAP answer names a role only if a certificate will follow."""
                client.config(dict(base,**missing));server=radius.Radius(HOST,both);user='aq-test';code,request,state,keys=server.exchange(struct.pack('!BBHB',2,0,len(user)+5,1)+user.encode(),None,user)
                reply=client.packet(request)[3];assert reply[4]==55 and not reply[5]&0x10,('an outer identity type without a certificate',reply[:6]);return {}
            check('TEAP outer certificate missing is not announced, '+label,announces)
            check('TEAP outer certificate missing, password login, '+label,simple(servers.start('TEAP',tls,eap_teap_auth=0,eap_teap_id=1),missing))
            check('TEAP outer certificate missing is not substituted, '+label,simple(servers.start('TEAP',tls,eap_teap_auth=2,eap_teap_id=0),dict(missing,TEAPAllowOuterCertificateOnly=True,TestIdentityHandle=True,UserPassword='incorrect-test-password'),False))
            check('TEAP machine whose certificate no allowed method uses, '+label,simple(servers.start('TEAP',tls,eap_teap_auth=0,eap_teap_id=4),{'Method':55,'TEAPIdentityType':1,'TEAPInnerEAPTypes':[26],'TEAPMachineUserName':'aq-machine-either','TEAPMachineCertificateSHA256':fingerprint}))
            machine_login=dict(Method=55,UserName='aq-machine',UserPassword='aq-machine-password',TEAPIdentityType=2,TEAPInnerEAPTypes=[26],TEAPUserName='aq-user-tls',TEAPUserCertificateSHA256=bytes(32))
            port=servers.start('TEAP',tls,eap_teap_auth=0,eap_teap_id=4);check('TEAP machine login without the user certificate, '+label,simple(port,machine_login))
            port=servers.start('TEAP',tls,eap_teap_auth=0,eap_teap_id=5);check('TEAP server requiring both, user certificate missing, '+label,simple(port,machine_login,False))
            # A missing certificate must not be replaced by the one supplied for other uses.
            port=servers.start('TEAP',tls,eap_teap_auth=0,eap_teap_id=1)
            check('TEAP missing certificate is not substituted, '+label,simple(port,dict(certificate,Method=55,UserName='aq-user-tls',TEAPIdentityType=1,TEAPInnerEAPTypes=[13],TEAPUserCertificateSHA256=bytes(32)),False))
            port=servers.start('TEAP',tls,eap_teap_auth=0,eap_teap_id=5)
            check('TEAP machine certificate named by TLSIdentityHandle, '+label,simple(port,{'Method':55,'TEAPIdentityType':1,'TEAPCertificateIdentityType':2,'TEAPInnerEAPTypes':[26,13],'TEAPMachineUserName':'aq-user-tls','TestIdentityHandle':True}))
    finally:servers.stop();directory.cleanup()
    print('TOTAL',args.arch,passed,'passed',len(failures),'failed',flush=True);sys.exit(1 if failures else 0)
if __name__=='__main__':main()
