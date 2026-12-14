#!/usr/bin/env python3
"""Extended native EAP interoperability and rejection cases; synthetic credentials."""
import argparse, hashlib, importlib.util, pathlib, struct, subprocess
spec=importlib.util.spec_from_file_location('radius',pathlib.Path(__file__).with_name('test-eap-radius.py'))
radius=importlib.util.module_from_spec(spec);spec.loader.exec_module(radius)
ROOT=radius.ROOT

def fingerprint(name):
    return hashlib.sha256(subprocess.check_output(['openssl','x509','-in',str(ROOT/'build/eap-matrix/certs'/name),'-outform','DER'])).digest()

def premature(client,host,port,config,chained=False):
    config=dict(config,TestFreshSession=port+config['Method']);client.config(config);user=config['UserName'];name=user.encode()
    packet=struct.pack('!BBHB',2,0,len(name)+5,1)+name
    state=None;server=radius.Radius(host,port)
    for step in range(160):
        code,request,state,keys=server.exchange(packet,state,user)
        assert code==11 and request,'fixture completed before injection'
        answer=client.packet(request)
        assert answer[0]!=2,'fixture failed before injection'
        ready=answer[5]&8 if chained else answer[5]&32
        if ready:
            rejected=client.packet(bytes([3,request[1],0,4]))
            assert rejected[0]!=1 and not rejected[4],'premature success released link keys'
            return
        packet=answer[3];assert packet,'fixture stopped before injection'
    raise AssertionError('injection point not reached')

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--arch',default='x86_64')
    parser.add_argument('--host',default='127.0.0.1')
    parser.add_argument('--reference-host',default='127.0.0.1')
    args=parser.parse_args();local=args.reference_host
    client=radius.Client(args.arch,ROOT/'build/eap-matrix/certs',ROOT/'build/stage/usr/share/aquatransport/aquatransport_engine.dylib')
    base={'UserPassword':'aq-test-password','TLSTrustedServerNames':['aquatransport-eap.test']}
    count=0
    def checked(name,port,config,host=local,expected=True,prompt=None):
        nonlocal count
        result=radius.run(client,host,port,config,expected=expected,duplicates=True,prompt_password=prompt)
        print('PASS',args.arch,name,result,flush=True);count+=1;return result
    try:
        # Client signing remains in Security/keychain, for all three NIST curves.
        for identity in ['ec0','ec1','ec2']:
            for port in [18120,18121]:
                config=dict(base,Method=13,UserName='aq-test',TestIdentity=identity)
                checked('ECDSA '+identity+' '+str(port),port,config,host=args.host)
                assert checked('ECDSA reconnect '+identity+' '+str(port),port,config,host=args.host)['resumed']
        methods=[('PAX',46,16),('PSK',47,16),('SAKE',48,32),('GPSK',51,32),('IKEv2',49,16),('EKE',53,0)]
        for name,method,length in methods:
            config=dict(base,Method=method,UserName='aq-'+name.lower())
            if length:config['EAPSharedSecret']=bytes(range(length))
            checked(name,28160,config)
            checked(name+' reconnect',28160,config)
            bad=dict(config)
            if length:bad['EAPSharedSecret']=bytes([255])+bytes(range(1,length))
            else:bad['UserPassword']='incorrect-test-password'
            checked(name+' rejects wrong credential',28160,bad,expected=False)
            for port in [28143,28142]:
                tunneled=dict(config,Method=55,TEAPIdentityType=1,TEAPInnerEAPTypes=[method])
                checked('TEAP '+name+' '+str(port),port,tunneled)
        for port in [28143,28142]:
            for user,method in [('aq-test',26),('aq-gtc',6),('aq-pwd',52),('aq-user-tls',13)]:
                config=dict(base,Method=55,UserName=user,TEAPIdentityType=1,TEAPInnerEAPTypes=[method])
                if method==13:config.update(ClientCertificate=True,TLSCertificateIsRequired=True)
                checked('TEAP inner '+str(method)+' '+str(port),port,config)
                assert checked('TEAP reconnect '+str(method)+' '+str(port),port,config)['resumed']
                checked('TEAP wrong server '+str(method)+' '+str(port),port,dict(config,TLSTrustedServerNames=['wrong.invalid']),expected=False)
                if method!=13:checked('TEAP wrong password '+str(method)+' '+str(port),port,dict(config,UserPassword='incorrect-test-password'),expected=False)
            certificate=dict(base,Method=55,UserName='aq-user-tls',TEAPIdentityType=1,TEAPInnerEAPTypes=[13],ClientCertificate=True,TLSCertificateIsRequired=True,TEAPRequireEMSK=True)
            checked('TEAP EMSK binding '+str(port),port,certificate)
            checked('TEAP certificate negotiation '+str(port),port,dict(certificate,UserName='aq-flex'))
            checked('TEAP password prompt '+str(port),port,dict(base,Method=55,UserName='aq-pwd',NoPassword=True,TEAPIdentityType=1,TEAPInnerEAPTypes=[52]),prompt='aq-test-password')
            checked('TEAP invalid binding '+str(port),port,dict(base,Method=55,UserName='aq-bad-teap',TEAPIdentityType=1,TEAPInnerEAPTypes=[26]),expected=False)
        for port in [28144,28145]:
            config=dict(base,Method=55,UserName='aq-test',TEAPIdentityType=1)
            checked('TEAP basic password '+str(port),port,config)
            checked('TEAP basic password prompt '+str(port),port,dict(config,NoPassword=True),prompt='aq-test-password')
            checked('TEAP basic wrong password '+str(port),port,dict(config,UserPassword='incorrect-test-password'),expected=False)
            checked('TEAP basic disabled by policy '+str(port),port,dict(config,TEAPAllowBasicPassword=False),expected=False)
        for port in [28146,28147]:
            config=dict(base,Method=55,UserName='aq-test',TEAPIdentityType=1,TEAPInnerEAPTypes=[26],TEAPMachineUserName='aq-machine',TEAPMachinePassword='aq-machine-password')
            checked('TEAP user and machine '+str(port),port,config)
            checked('TEAP wrong machine password '+str(port),port,dict(config,TEAPMachinePassword='incorrect-test-password'),expected=False)
            checked('TEAP invalid second binding '+str(port),port,dict(config,TEAPMachineUserName='aq-machine-bad'),expected=False)
            premature(client,local,port,config,chained=True);print('PASS',args.arch,'TEAP cannot skip second stage',port,flush=True);count+=1
            dual=dict(config,UserName='aq-user-tls',TEAPInnerEAPTypes=[13],ClientCertificate=True,TLSCertificateIsRequired=True,TEAPMachineUserName='aq-machine-tls',TEAPMachineCertificateSHA256=fingerprint('client2.pem'))
            checked('TEAP distinct certificates '+str(port),port,dual)
            assert checked('TEAP distinct certificates reconnect '+str(port),port,dual)['resumed']
            checked('TEAP wrong machine certificate '+str(port),port,dict(dual,TEAPMachineCertificateSHA256=fingerprint('client.pem')),expected=False)
            checked('TEAP EC machine certificate '+str(port),port,dict(dual,TEAPMachineUserName='aq-machine-ec',TEAPMachineCertificateSHA256=fingerprint('client-ec0.pem')))
            checked('TEAP certificate then password '+str(port),port,dict(config,UserName='aq-user-tls',TEAPInnerEAPTypes=[13,26],ClientCertificate=True,TLSCertificateIsRequired=True))
            checked('TEAP password then certificate '+str(port),port,dict(config,TEAPInnerEAPTypes=[26,13],TEAPMachineUserName='aq-machine-tls',TEAPMachineCertificateSHA256=fingerprint('client2.pem')))
        for port in [28148,28149]:
            config=dict(base,Method=55,UserName='aq-test',TEAPIdentityType=1,ClientCertificate=True,TLSCertificateIsRequired=True,TEAPOuterClientCertificate=True,TEAPAllowOuterCertificateOnly=True)
            checked('TEAP outer certificate '+str(port),port,config)
            checked('TEAP outer-only disabled '+str(port),port,dict(config,TEAPAllowOuterCertificateOnly=False),expected=False)
        for method,port,extra in [(21,18133,{'TTLSInnerAuthentication':'EAP','TTLSInnerEAPTypes':[26]}),(25,18135,{'AcceptEAPTypes':[26]}),(43,18137,{'EAPFASTUsePAC':False,'AcceptEAPTypes':[26]}),(55,18142,{'TEAPIdentityType':1,'TEAPInnerEAPTypes':[26]})]:
            config=dict(base,Method=method,UserName='aq-test');config.update(extra)
            host=args.host if method==21 else local;port=port if method==21 else port+10000
            premature(client,host,port,config);print('PASS',args.arch,'no success after outer TLS alone',method,flush=True);count+=1
        for method in [13,21,25,43,55]:
            client.config(dict(base,Method=method,UserName='aq-test'))
            result=client.packet(bytes([1,1,0,10,method,0xc0,0x7f,0xff,0xff,0xff]))
            assert result[0]==2 and not result[4];print('PASS',args.arch,'oversized TLS flight rejected',method,flush=True);count+=1
        print('TOTAL',args.arch,count,'checks passed',flush=True)
    finally:client.close()
if __name__=='__main__':main()
