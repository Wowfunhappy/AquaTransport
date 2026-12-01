import os
import select
import sys
sys.path.insert(0,os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),'build','cloudtabs-system'))
from events import Channel,Channels,post
name='org.aquatransport.cloudtabs.test.%d'%os.getpid()
channel=Channel(name)
try:
    assert not select.select([channel.fd],[],[],0.05)[0]
    post(name)
    assert select.select([channel.fd],[],[],2)[0]
    channel.wait()
    assert not select.select([channel.fd],[],[],0.05)[0]
finally:channel.close()
print('PASS: native notification wakes the worker and drains without a refresh timer')

names={'tabs':name+'.tabs','history':name+'.history'}
channels=Channels(names)
try:
    post(names['tabs']);post(names['history'])
    assert channels.wait()==set(names)
    assert not any(select.select([channel.fd],[],[],0.05)[0] for channel in channels.channels.values())
finally:channels.close()
print('PASS: feature notifications coalesce while preserving their sync scope')
