#!/usr/bin/env python3
import argparse,importlib.util,pathlib
spec=importlib.util.spec_from_file_location('radius',pathlib.Path(__file__).with_name('test-eap-radius.py'));r=importlib.util.module_from_spec(spec);spec.loader.exec_module(r)
p=argparse.ArgumentParser();p.add_argument('--arch',default='x86_64');args=p.parse_args()
c=r.Client(args.arch,r.ROOT/'build/eap-matrix-192/certs',r.ROOT/'build/stage/usr/share/aquatransport/aquatransport_engine.dylib')
try:
 for port in [28163,28164]:
  config=dict(Method=13,UserName='aq-test',TLSRequire192BitSecurity=True,TLSTrustedServerNames=['aquatransport-eap.test'])
  print('PASS',args.arch,'CNSA EAP-TLS',port,r.run(c,'127.0.0.1',port,config,duplicates=True),flush=True)
  print('PASS',args.arch,'CNSA reconnect',port,r.run(c,'127.0.0.1',port,config,duplicates=True),flush=True)
  for curve in ['ec0','ec2']:
   bad=dict(config,TestIdentity=curve)
   print('PASS',args.arch,'reject non-P384 identity',port,curve,r.run(c,'127.0.0.1',port,bad,expected=False),flush=True)
finally:c.close()
