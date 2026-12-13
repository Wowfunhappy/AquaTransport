#!/usr/bin/env python3
"""Suite-B-128 EAP-TLS with both permitted authentication curves."""
import argparse,importlib.util,pathlib
spec=importlib.util.spec_from_file_location('radius',pathlib.Path(__file__).with_name('test-eap-radius.py'));r=importlib.util.module_from_spec(spec);spec.loader.exec_module(r)
p=argparse.ArgumentParser();p.add_argument('--arch',default='x86_64');args=p.parse_args()
c=r.Client(args.arch,r.ROOT/'build/eap-matrix-192/certs',r.ROOT/'build/stage/usr/share/aquatransport/aquatransport_engine.dylib')
try:
 for port in [28165,28166]:
  for identity in [None,'ec0','ec2']:
   config=dict(Method=13,UserName='aq-test',TLSRequireSuiteB128BitSecurity=True,TLSTrustedServerNames=['aquatransport-eap.test'])
   if identity:config['TestIdentity']=identity
   result=r.run(c,'127.0.0.1',port,config,expected=identity!='ec2',duplicates=True)
   print('PASS',args.arch,'Suite-B-128',port,identity or 'P384',result,flush=True)
   if identity!='ec2':print('PASS',args.arch,'Suite-B-128 reconnect',port,identity or 'P384',r.run(c,'127.0.0.1',port,config,duplicates=True),flush=True)
finally:c.close()
