#!/usr/bin/env python3
"""Synthetic SIM/AKA interoperability; never uses a subscriber SIM or prints keys."""
import argparse,importlib.util,pathlib
spec=importlib.util.spec_from_file_location('radius',pathlib.Path(__file__).with_name('test-eap-radius.py'))
radius=importlib.util.module_from_spec(spec);spec.loader.exec_module(radius)
def main():
    p=argparse.ArgumentParser();p.add_argument('--arch',default='x86_64');args=p.parse_args()
    client=radius.Client(args.arch,radius.ROOT/'build/eap-matrix/certs',radius.ROOT/'build/stage/usr/share/aquatransport/aquatransport_engine.dylib')
    original=radius.Radius
    class RecordingRadius(original):
        packets=[]
        def exchange(self,*args):
            result=super().exchange(*args)
            if result[1] and result[1][0]==1:self.packets.append(result[1])
            return result
    radius.Radius=RecordingRadius
    try:
        for method,prefix in [(18,'1'),(23,'0'),(50,'6')]:
            secret='000102030405060708090a0b0c0d0e0f:101112131415161718191a1b1c1d1e1f'+('' if method==18 else ':000000000000')
            config=dict(Method=method,UserName=prefix+'001010123456789',NoPassword=True,EAPSIMMilenage=secret,EAPMethodOptions='result_ind=1')
            for name,case,expected in [('full',config,True),('reconnect',config,True),('wrong key',dict(config,EAPSIMMilenage='ff'+secret[2:]),False)]:
                RecordingRadius.packets=[]
                result=radius.run(client,'127.0.0.1',28162,case,expected=expected,duplicates=True)
                # Status 1 would make the client discard a PIN that the card accepted.
                assert expected or result['status']!=1,('a refused SIM is reported as a wrong password',result)
                # The server learns why: Client-Error for SIM, Authentication-Reject for AKA.
                assert expected or result['last_reply'][4:6]==bytes([method,14 if method==18 else 2]),('the server was not told',result['last_reply'])
                print('PASS',args.arch,method,name,result,flush=True)
                if name=='full':
                    captured=list(RecordingRadius.packets)
                    print('PASS',args.arch,method,'fast reauthentication',radius.run(client,'127.0.0.1',28162,config,continue_session=True,duplicates=True),flush=True)
                    assert any(len(packet)>5 and packet[4]==method and packet[5]==13 for packet in RecordingRadius.packets),'server did not use fast reauthentication'
                    RecordingRadius.packets=captured
                if name=='full' and method!=18:
                    captured=list(RecordingRadius.packets)
                    # A different process must reject an already-used authenticated AUTN.
                    other=radius.Client(args.arch,radius.ROOT/'build/eap-matrix/certs',radius.ROOT/'build/stage/usr/share/aquatransport/aquatransport_engine.dylib')
                    try:
                        other.config(config);seen=False
                        for request in captured:
                            answer=other.packet(request)
                            if len(request)>5 and request[4]==method and request[5]==1:
                                assert answer[3] and answer[3][5]==4 and not answer[4], 'replayed AUTN did not require resynchronization'
                                rejected=other.packet(bytes([3,request[1],0,4]))
                                assert rejected[0]!=1 and not rejected[4];seen=True;break
                        assert seen;print('PASS',args.arch,method,'cross-process replay rejected',flush=True)
                    finally:other.close()
        # eapolclient replaces its user name with a temporary one after a login. The IMSI in the
        # profile stays the permanent name.
        for method,prefix in [(18,'1'),(23,'0'),(50,'6')]:
            secret='000102030405060708090a0b0c0d0e0f:101112131415161718191a1b1c1d1e1f'+('' if method==18 else ':000000000000')
            config=dict(Method=method,NoPassword=True,EAPSIMMilenage=secret,EAPSIMIMSI='001010123456789')
            print('PASS',args.arch,method,'permanent name from the IMSI',radius.run(client,'127.0.0.1',28162,config,wire_identity=prefix+'001010123456789'),flush=True)
        for method in [18,23,50]:
            result=client.config(dict(Method=method,UserName='test',NoPassword=True,EAPSIMReader='AquaTransport nonexistent test reader'),allow_failure=True)
            assert result[1]!=0 and not result[4];print('PASS',args.arch,method,'missing smartcard reader fails closed',flush=True)
            result=client.config(dict(Method=method,UserName='test',NoPassword=True,EAPSIMMilenage='invalid'),allow_failure=True)
            assert result[1]==17 and not result[4];print('PASS',args.arch,method,'malformed software credential rejected',flush=True)
    finally:client.close()
if __name__=='__main__':main()
