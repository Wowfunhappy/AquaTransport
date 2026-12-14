#!/usr/bin/env python3
"""End-to-end Apple EAP/RADIUS tests. Synthetic credentials; never print MSKs/PACs."""
import argparse, hashlib, hmac, os, pathlib, plistlib, select, socket, struct, subprocess, sys
ROOT=pathlib.Path(__file__).resolve().parents[1]
SECRET=b'aq-radius-test-secret'
def attr(t,v):
    assert len(v)<=253
    return bytes([t,len(v)+2])+v
def attrs(data):
    result=[];i=0
    while i<len(data):
        assert i+2<=len(data) and data[i+1]>=2 and i+data[i+1]<=len(data),'invalid RADIUS attribute'
        result.append((data[i],data[i+2:i+data[i+1]],i));i+=data[i+1]
    return result
class Radius:
    def __init__(self,host,port):
        self.s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);self.s.settimeout(8)
        if os.environ.get('AQ_EAP_TEST_SOURCE') and not host.startswith('127.'):
            self.s.bind((os.environ['AQ_EAP_TEST_SOURCE'],0))
        self.s.connect((host,port));self.ident=0
    def exchange(self,eap,state,user):
        self.ident=(self.ident+1)%256;auth=os.urandom(16)
        a=attr(1,user.encode())+attr(4,socket.inet_aton(self.s.getsockname()[0]))+attr(5,struct.pack('!I',1))+attr(6,struct.pack('!I',2))+attr(61,struct.pack('!I',19))+attr(31,b'02-00-00-00-00-01')
        if state:a+=attr(24,state)
        for i in range(0,len(eap),253):a+=attr(79,eap[i:i+253])
        a+=attr(80,bytes(16));header=struct.pack('!BBH',1,self.ident,20+len(a))+auth
        mac=hmac.new(SECRET,header+a,hashlib.md5).digest();packet=header+a[:-16]+mac
        for attempt in range(3):
            self.s.send(packet)
            try:r=self.s.recv(65535);break
            except socket.timeout:
                if attempt==2:raise
        assert len(r)>=20 and r[1]==self.ident and struct.unpack('!H',r[2:4])[0]==len(r),'invalid RADIUS response'
        assert hmac.compare_digest(r[4:20],hashlib.md5(r[:4]+auth+r[20:]+SECRET).digest()),'invalid response authenticator'
        aa=attrs(r[20:]);em=b''.join(v for t,v,_ in aa if t==79)
        ma=[(v,pos) for t,v,pos in aa if t==80]
        assert len(ma)==1 and len(ma[0][0])==16,'missing message authenticator'
        v,pos=ma[0];body=bytearray(r);body[4:20]=auth;body[22+pos:38+pos]=bytes(16)
        assert hmac.compare_digest(v,hmac.new(SECRET,body,hashlib.md5).digest()),'invalid message authenticator'
        st=next((v for t,v,_ in aa if t==24),None)
        keys={}
        for t,v,_ in aa:
            if t!=26 or len(v)<10 or v[:4]!=struct.pack('!I',311) or v[4] not in (16,17):continue
            salt=v[6:8];cipher=v[8:];assert len(cipher)%16==0
            plain=b'';prev=auth+salt
            for i in range(0,len(cipher),16):
                plain+=bytes(a^b for a,b in zip(cipher[i:i+16],hashlib.md5(SECRET+prev).digest()));prev=cipher[i:i+16]
            assert plain and 0<plain[0]<=len(plain)-1
            keys[v[4]]=plain[1:1+plain[0]]
        return r[0],em,st,keys
class Client:
    def __init__(self,arch,certs,engine):
        self.out=ROOT/'build/eap-matrix';env=os.environ.copy();env['AQUATRANSPORT_DIR']=str(self.out/'startup');env['DYLD_INSERT_LIBRARIES']=str(self.out/'identity-isolation.dylib')
        der=certs.parent/'ca.der';subprocess.run(['openssl','x509','-in',str(certs/'ca.pem'),'-outform','DER','-out',str(der)],check=True)
        self.p=subprocess.Popen(['arch','-'+arch,str(self.out/'eap-matrix-client'),str(engine),str(self.out),str(certs/'client.p12'),str(der),str(self.out/'runtime')],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,env=env)
    def read(self,n):
        data=b''
        while len(data)<n:
            if not select.select([self.p.stdout],[],[],30)[0]:raise RuntimeError('native plugin timed out')
            b=os.read(self.p.stdout.fileno(),n-len(data))
            if not b:raise RuntimeError('native plugin exited: '+self.p.stderr.read().decode(errors='replace'))
            data+=b
        return data
    def result(self):
        state,status,error,n,k,flags=struct.unpack('!6I',self.read(24));assert n<=65535 and k<=128
        return state,status,error,self.read(n),self.read(k),flags
    def config(self,config,allow_input=False,allow_failure=False):
        b=plistlib.dumps(config);self.p.stdin.write(struct.pack('!II',0,len(b))+b);self.p.stdin.flush();r=self.result();assert allow_failure or r[1]==0 or (allow_input and r[1]==3),('init',r[:3]);return r
    def identity(self):
        self.p.stdin.write(struct.pack("!I",0xfffffffd));self.p.stdin.flush();return self.result()[3]
    def update_password(self,password):
        b=plistlib.dumps({'UserPassword':password});self.p.stdin.write(struct.pack('!II',0xfffffffe,len(b))+b);self.p.stdin.flush();return self.result()
    def packet(self,p):
        self.p.stdin.write(struct.pack('!I',len(p))+p);self.p.stdin.flush();return self.result()
    def close(self):
        try:self.p.stdin.close()
        except BrokenPipeError:pass
        try:self.p.wait(timeout=10)
        except subprocess.TimeoutExpired:self.p.terminate();self.p.wait(timeout=5)
        err=self.p.stderr.read().decode(errors='replace')
        if self.p.returncode:print(err,file=sys.stderr)
        assert self.p.returncode==0,self.p.returncode

def run(client,host,port,config,expected=True,duplicates=False,prompt_password=None,continue_session=False,wire_identity=None):
    if continue_session:
        eap=client.identity();username=eap[5:].decode();assert username!=config.get('UserName'),'server did not provide a reauthentication identity'
    else:
        client.config(config,allow_input=prompt_password is not None);username=wire_identity or config.get('UserName','aq-test');identity=username.encode();eap=struct.pack('!BBHB',2,0,5+len(identity),1)+identity
    state=None;radius=Radius(host,port)
    native=None;allflags=0;prompted=False
    for step in range(150):
        code,request,state,keys=radius.exchange(eap,state,username)
        assert request,'RADIUS reply missing EAP'
        native=client.packet(request)
        if native[1]==3 and prompt_password is not None:
            again=client.packet(request);assert again[1]==3 and not again[4],'pending prompt changed on retransmission'
            client.update_password(prompt_password);native=client.packet(request);prompt_password=None;prompted=True
        cs,status,error,eap,msk,flags=native;allflags|=flags
        assert status!=3,('asked again after the answer' if prompted else 'asked for input',cs,status,error,step+1)
        if code==2:
            assert expected,'unexpected authentication success'
            assert cs==1 and status==0,('client did not accept',cs,status,error)
            assert len(msk)==64 and 16 in keys and 17 in keys,'missing key material'
            assert hmac.compare_digest(msk,keys[17]+keys[16]),'client/server MSK mismatch'
            return {'rounds':step+1,'resumed':bool(allflags&1),'pac_provisioned':bool(allflags&2),'crypto_binding':bool(allflags&4),'prompted':prompted}
        if code==3 and expected and config.get('EAPFASTProvisionPACAnonymously') and allflags&2:
            return {'pac_provisioned':True,'requires_reconnect':True,'rounds':step+1}
        if code==3 or cs==2:
            assert not expected,('authentication failed',code,cs,status,error,step+1)
            return {'rejected':True,'rounds':step+1,'status':status,'error':error,'last_reply':eap}
        assert code==11 and eap,('no response',code,cs,status,error,step+1)
        if duplicates and step%3==1:
            again=client.packet(request);assert again[3]==eap,'retransmission changed response'
    raise RuntimeError('EAP exchange exceeded 150 rounds')

def main():
    p=argparse.ArgumentParser();p.add_argument('--host',default='127.0.0.1');p.add_argument('--arch',default='x86_64');p.add_argument('--case',default='all');p.add_argument('--corrected-peap-host','--reference-host',dest='corrected_peap_host');p.add_argument('--certs',type=pathlib.Path,default=ROOT/'build/eap-matrix/certs');p.add_argument('--engine',type=pathlib.Path,default=ROOT/'build/stage/usr/share/aquatransport/aquatransport_engine.dylib');args=p.parse_args()
    cases=[('TLS12',18120,{'Method':13}),('TLS13',18121,{'Method':13}),('PEAP',18122,{'Method':25,'AcceptEAPTypes':[26]}),('PEAPv0',18126,{'Method':25,'AcceptEAPTypes':[26]}),('PEAPv0-GTC',18126,{'Method':25,'AcceptEAPTypes':[6]}),('PEAPv0-MD5',18126,{'Method':25,'AcceptEAPTypes':[4]}),('PEAPv1',18127,{'Method':25,'AcceptEAPTypes':[26]}),('PEAP-GTC',18122,{'Method':25,'AcceptEAPTypes':[6]}),('PEAP-MD5',18122,{'Method':25,'AcceptEAPTypes':[4]}),('TTLS-PAP',18123,{'Method':21,'TTLSInnerAuthentication':'PAP'}),('TTLS-CHAP',18123,{'Method':21,'TTLSInnerAuthentication':'CHAP'}),('TTLS-MSCHAP',18123,{'Method':21,'TTLSInnerAuthentication':'MSCHAP'}),('TTLS-MSCHAPv2',18123,{'Method':21,'TTLSInnerAuthentication':'MSCHAPv2'}),('TTLS-EAP',18123,{'Method':21,'TTLSInnerAuthentication':'EAP','TTLSInnerEAPTypes':[26]}),('TTLS-EAP-GTC',18123,{'Method':21,'TTLSInnerAuthentication':'EAP','TTLSInnerEAPTypes':[6]}),('TTLS-EAP-MD5',18123,{'Method':21,'TTLSInnerAuthentication':'EAP','TTLSInnerEAPTypes':[4]}),('PEAP-TLS12',18126,{'Method':25,'AcceptEAPTypes':[13],'ClientCertificate':True,'TLSCertificateIsRequired':True}),('PEAP-TLS13',18132,{'Method':25,'AcceptEAPTypes':[13],'ClientCertificate':True,'TLSCertificateIsRequired':True}),('FAST-GTC',18124,{'Method':43,'EAPFASTUsePAC':True,'EAPFASTProvisionPAC':True,'EAPFASTProvisionPACAnonymously':False}),('FAST-auth',18124,{'Method':43,'EAPFASTUsePAC':True,'EAPFASTProvisionPAC':True,'EAPFASTProvisionPACAnonymously':False,'AcceptEAPTypes':[26]}),('FAST-anon',18124,{'Method':43,'EAPFASTUsePAC':True,'EAPFASTProvisionPAC':True,'EAPFASTProvisionPACAnonymously':True,'AcceptEAPTypes':[26]})]
    cases.append(('TTLS-TLS12',18123,{'Method':21,'TTLSInnerAuthentication':'EAP','TTLSInnerEAPTypes':[13],'ClientCertificate':True,'TLSCertificateIsRequired':True}))
    cases.append(('TTLS-TLS13',18136,{'Method':21,'TTLSInnerAuthentication':'EAP','TTLSInnerEAPTypes':[13],'ClientCertificate':True,'TLSCertificateIsRequired':True}))
    for name,types in [('FAST13',[26]),('FAST13-GTC',[6]),('FAST-TLS13',[13])]:
        config={'Method':43,'EAPFASTUsePAC':False,'EAPFASTProvisionPAC':False,'EAPFASTProvisionPACAnonymously':False,'AcceptEAPTypes':types}
        if types==[13]:config.update(ClientCertificate=True,TLSCertificateIsRequired=True)
        cases.append((name,18137,config))
    for port,group in [(18138,'P256'),(18139,'P384'),(18140,'P521')]:
        cases.append(('PWD-'+group,port,{'Method':52,'TestMTU':96}))
    cases.extend([
        ('PEAP-PWD',18135,{'Method':25,'AcceptEAPTypes':[52],'TestMTU':96}),
        ('TTLS-PWD',18136,{'Method':21,'TTLSInnerAuthentication':'EAP','TTLSInnerEAPTypes':[52],'TestMTU':96}),
        ('FAST-PWD',18137,{'Method':43,'EAPFASTUsePAC':False,'AcceptEAPTypes':[52],'TestMTU':96})])
    for name,port,config in list(cases):
        if port==18123 and not config.get('ClientCertificate'):
            cases.append((name+'-outer13',18133,dict(config)))
        elif name in ('PEAPv0','PEAPv0-GTC','PEAPv0-MD5','PEAPv1'):
            cases.append((name+'-outer13',18135 if name.startswith('PEAPv0') else 18134,dict(config)))
    client=Client(args.arch,args.certs,args.engine)
    if args.case=='prompts':
        assert args.corrected_peap_host,'prompts require --reference-host'
        try:
            for port,method,extra in [(28138,52,{}),(28135,25,{'AcceptEAPTypes':[52]}),(28136,21,{'TTLSInnerAuthentication':'EAP','TTLSInnerEAPTypes':[52]}),(28137,43,{'EAPFASTUsePAC':False,'AcceptEAPTypes':[52]}),(28135,25,{'AcceptEAPTypes':[6]}),(28137,43,{'EAPFASTUsePAC':False,'AcceptEAPTypes':[6]})]:
                config={'Method':method,'UserName':'aq-test' if method==52 else 'aq-gtc' if extra.get('AcceptEAPTypes')==[6] else 'aq-pwd','NoPassword':True,'TLSTrustedServerNames':['aquatransport-eap.test'],'TestMTU':96};config.update(extra)
                r=run(client,args.corrected_peap_host,port,config,duplicates=True,prompt_password='aq-test-password')
                print('PASS',args.arch,'password prompt and retransmission',method,extra,r,flush=True)
            for inner in ['PAP','CHAP','MSCHAP','MSCHAPv2']:
                config={'Method':21,'TTLSInnerAuthentication':inner,'UserName':'aq-test','NoPassword':True,'TLSTrustedServerNames':['aquatransport-eap.test']}
                print('PASS',args.arch,'TTLS password prompt',inner,run(client,args.host,18133,config,duplicates=True,prompt_password='aq-test-password'),flush=True)
        finally:client.close()
        return
    if args.case=='ticketless':
        # The server sends an empty TTLS message after a TLS 1.3 handshake.
        try:
            for inner in ['PAP','MSCHAPv2']:
                config={'Method':21,'TTLSInnerAuthentication':inner,'UserName':'aq-test','UserPassword':'aq-test-password','TLSTrustedServerNames':['aquatransport-eap.test']}
                print('PASS',args.arch,'TTLS without session tickets',inner,run(client,args.host,28172,config,duplicates=True),flush=True)
                run(client,args.host,28172,dict(config,UserPassword='incorrect-test-password'),expected=False);print('PASS',args.arch,'TTLS without session tickets',inner,'wrong password rejected',flush=True)
        finally:client.close()
        return
    if args.case=='security':
        try:
            config={'Method':13,'TLSTrustedServerNames':['aquatransport-eap.test']}
            for port,label,accepted in [(18128,'missing',True),(18129,'revoked',False),(18130,'expired',True),(18131,'invalid signature',True)]:
                run(client,args.host,port,config,expected=accepted)
                print('PASS',args.arch,'TLS13 OCSP',label,'accepted' if accepted else 'rejected',flush=True)
            if args.corrected_peap_host:
                bad={'Method':43,'AcceptEAPTypes':[6],'UserName':'aq-bad-binding','UserPassword':'aq-test-password','TLSTrustedServerNames':['aquatransport-eap.test'],'EAPFASTUsePAC':False}
                run(client,args.corrected_peap_host,28137,bad,expected=False)
                print('PASS',args.arch,'invalid FAST13 compound binding rejected',flush=True)
            for method in (13,21,25,43,52):
                client.config(dict(config,Method=method))
                result=client.packet(bytes([3,1,0,4]))
                assert result[0]!=1 and not result[4],('premature success accepted',method)
                print('PASS',args.arch,'premature EAP Success rejected',method,flush=True)
            for properties in ({'TLSMinimumVersion':'1.3','TLSMaximumVersion':'1.2'},
                               {'TLSMinimumVersion':'invalid'}):
                run(client,args.host,18120,dict(config,**properties),expected=False)
                print('PASS',args.arch,'invalid TLS version policy rejected',flush=True)
        finally:client.close()
        return
    try:
        for name,port,config in cases:
            if args.case not in ('all',name):continue
            host=args.host
            if args.corrected_peap_host and port in (18132,18135,18136,18137,18138,18139,18140):host=args.corrected_peap_host;port+=10000
            config.update({'UserName':'aq-tls' if name.startswith(('PEAP-TLS','TTLS-TLS','FAST-TLS')) else 'aq-pwd' if name.endswith('-PWD') else 'aq-gtc' if '-GTC' in name else 'aq-md5' if '-MD5' in name else 'aq-test','UserPassword':'aq-test-password','TLSTrustedServerNames':['aquatransport-eap.test']})
            if config['Method']==43:config['ResetPACs']=True
            r=run(client,host,port,config,duplicates=True);assert r.get('crypto_binding') or not name.startswith(('PEAPv0','FAST13','FAST-TLS13','PEAP-PWD','FAST-PWD')),(name,'missing crypto binding');assert r.get('pac_provisioned') or not config.get('EAPFASTProvisionPAC'),(name,'no PAC was provisioned');config.pop('ResetPACs',None);print('PASS',args.arch,name,r,flush=True)
            r=run(client,host,port,config);assert r.get('resumed') or config['Method']==52,(name,'resumption not used',r);print('PASS',args.arch,name,'reconnect',r,flush=True)
            if config['Method']==13 or config.get('ClientCertificate'):
                other=dict(config,TestIdentity=True);r=run(client,host,port,other);assert not r['resumed'],'certificate identity crossed cache boundary';print('PASS',args.arch,name,'alternate identity full handshake',r,flush=True)
                r=run(client,host,port,config);assert r['resumed'];print('PASS',args.arch,name,'original identity cache retained',r,flush=True)
                bad=dict(config,TestIdentity='untrusted');r=run(client,host,port,bad,expected=False);print('PASS',args.arch,name,'untrusted client identity rejected',r,flush=True)
            if config['Method']!=13 and not config.get('ClientCertificate'):
                bad=dict(config,UserPassword='incorrect-test-password');r=run(client,host,port,bad,expected=False);print('PASS',args.arch,name,'wrong password rejected',r,flush=True)
            if config['Method']!=52:
                bad=dict(config,TLSTrustedServerNames=['wrong.invalid']);bad.update({'EAPFASTUsePAC':False,'EAPFASTProvisionPACAnonymously':False}) if config['Method']==43 else None;r=run(client,host,port,bad,expected=False);print('PASS',args.arch,name,'wrong server rejected',r,flush=True)
    finally:client.close()
if __name__=='__main__':main()
