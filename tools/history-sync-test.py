# -*- coding: utf-8 -*-
from __future__ import print_function,unicode_literals
import os,sys,tempfile,shutil,datetime,unittest,zlib,hashlib
sys.path.insert(0,os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),'build','cloudtabs-system'))
import history,client,plists
from compat import Path
from client import CloudKit,pb,parse,sub,one,text
from keychain import fields,value
from pcs import Protection
from crypto import derive_key,to_bytes
from publish import identifier

class Connection(object):
 def __init__(self):self.calls=[]
 def perform(self,kind,payload,path,flow):self.calls.append((kind,parse(payload),path,flow));return {}
class WireRemote(history.Remote):
 def __init__(self):pass

class HistoryTests(unittest.TestCase):
 def test_history_state_uses_small_restart_safe_journal(self):
  directory=tempfile.mkdtemp(prefix='aq-history-journal-');previous=(client.STATE,history.STATE,history._state_account,history._state_baseline,history._state_current)
  try:
   client.STATE=Path(directory);history.STATE=Path(directory);history._state_account=history._state_baseline=history._state_current=None
   base={'https://%d.invalid/'%index:{'URL':'https://%d.invalid/'%index,'Title':'','Time':float(index),'HTTPNonGet':False,'LoadSuccessful':True} for index in range(100)}
   value={'Version':1,'Account':'fixture','Base':base};client.private_write(history.STATE_FILE,plists.dumps(value,fmt=plists.FMT_BINARY))
   state=history.history_state('fixture');state['Base']=dict(state['Base']);state['Base']['https://new.invalid/']={'URL':'https://new.invalid/','Title':'New','Time':200.0,'HTTPNonGet':False,'LoadSuccessful':True};history.write_history_state(state)
   self.assertTrue((Path(directory)/history.STATE_JOURNAL).is_file());self.assertLess((Path(directory)/history.STATE_JOURNAL).lstat().st_size,(Path(directory)/history.STATE_FILE).lstat().st_size)
   history._state_account=history._state_baseline=history._state_current=None
   self.assertIn('https://new.invalid/',history.history_state('fixture')['Base'])
  finally:
   client.STATE,history.STATE,history._state_account,history._state_baseline,history._state_current=previous;shutil.rmtree(directory)
 def test_record_change_pagination_preserves_token_and_deletions(self):
  zone=pb((1,pb((1,'History'))),(2,pb((1,'owner'))));first_id=identifier('first',zone);second_id=identifier('second',zone)
  first=pb((2,first_id),(3,pb((1,'Visits'))));tokens=[]
  class FakeConnection(CloudKit):
   def __init__(self):pass
   def perform(self,kind,payload,path,flow):
    request=parse(payload);tokens.append(one(request,1))
    if len(tokens)==1:return parse(pb((1,pb((1,first_id),(4,2),(5,first))),(2,b'token-1'),(4,1)))
    return parse(pb((1,pb((1,second_id),(4,3))),(2,b'token-2'),(4,3)))
  events,token=FakeConnection().record_changes(zone)
  self.assertEqual(events,[(first_id,first),(second_id,None)]);self.assertEqual(token,b'token-2');self.assertEqual(tokens,[None,b'token-1'])
 def test_full_fetch_replays_delete_and_recreate_in_server_order(self):
  zone=pb((1,pb((1,'History'))));record_id=identifier('same',zone);old=pb((2,record_id),(3,pb((1,'Old'))));new=pb((2,record_id),(3,pb((1,'New'))))
  class Replay(CloudKit):
   def __init__(self):pass
   def record_changes(self,unused):return [(record_id,old),(record_id,None),(record_id,new)],b'token'
  self.assertEqual(Replay().records(zone),[new])
 def test_history_cloud_cache_decrypts_only_changed_records(self):
  directory=tempfile.mkdtemp(prefix='aq-history-cloud-cache-');previous=(client.STATE,history.STATE,history.decrypt_zone)
  zone=pb((1,pb((1,'History'))),(2,pb((1,'owner'))));raw_zone=pb((1,zone));first_id=identifier('first',zone);second_id=identifier('second',zone)
  third_id=identifier('third',zone);first=pb((2,first_id),(3,pb((1,'Visits'))));second=pb((2,second_id),(3,pb((1,'Visits'))));third=pb((2,third_id),(3,pb((1,'Visits'))));updated=pb((2,first_id),(3,pb((1,'Visits'))),(4,1))
  calls=[]
  class FakeConnection(object):
   def __init__(self,replies):self.replies=list(replies);self.tokens=[]
   def record_changes(self,unused,token=None):self.tokens.append(token);return self.replies.pop(0)
  def decrypt(cache,**unused):
   names=[history.record_name(one(parse(raw),2)) for raw in cache['records']];calls.append(names)
   payload=zlib.compress(plists.dumps({'ClientVersion':3,'Visits':[]},fmt=plists.FMT_BINARY))
   return [{'id':name,'type':'Visits','fields':{'Version':1,'EncryptedData':payload}} for name in names]
  try:
   client.STATE=Path(directory);history.STATE=Path(directory);history.decrypt_zone=decrypt
   connection=FakeConnection([([(first_id,first),(second_id,second)],b'token-1'),([(first_id,updated),(second_id,None)],b'token-2'),([(third_id,third)],b'token-3'),([],b'token-3')])
   records,ack=history.cached_records(connection,raw_zone,'fixture');self.assertEqual([item['id'] for item in records],['first','second']);self.assertEqual(ack,set())
   records,ack=history.cached_records(connection,raw_zone,'fixture');self.assertEqual([item['id'] for item in records],['first']);self.assertEqual(ack,set())
   records,ack=history.cached_records(connection,raw_zone,'fixture',known_records=set(['third']));self.assertIsNone(records);self.assertEqual(ack,set(['third']))
   records,ack=history.cached_records(connection,raw_zone,'fixture');self.assertIsNone(records);self.assertEqual(ack,set())
   self.assertEqual(calls,[['first','second'],['first'],['third']]);self.assertEqual(connection.tokens,[None,b'token-1',b'token-2',b'token-3'])
   other=FakeConnection([([(second_id,second)],b'token-other')])
   records,ack=history.cached_records(other,raw_zone,'other-account');self.assertEqual([item['id'] for item in records],['second']);self.assertEqual(ack,set())
   self.assertEqual(other.tokens,[None]);self.assertEqual(calls[-1],['second'])
  finally:
   client.STATE,history.STATE,history.decrypt_zone=previous;shutil.rmtree(directory)
 def test_encrypted_visit_and_tombstone_records(self):
  remote=WireRemote();remote.connection=Connection();remote.parent_keys=[derive_key(256,to_bytes(1,32))]
  remote.zone_id=pb((1,pb((1,'History'),(2,6))),(2,pb((1,'fixture-owner'),(2,7))))
  remote.zone=parse(pb((1,remote.zone_id),(3,pb((2,'zone-tag')))))
  visit={'URL':'https://example.invalid/','Title':'Fixture','VisitTime':123.5,'HTTPNonGet':False,'LoadSuccessful':True}
  history.Remote.save_batch(remote,'Visits',[visit],'device',lambda:True)
  kind,request,path,flow=remote.connection.calls[-1];self.assertEqual((kind,path,flow),(210,'/ckdatabase/api/client/record/save','CKDModifyRecordsOperation'))
  record=sub(request,1);record_id=text(sub(sub(record,2),1),1);keys,_=Protection(one(sub(record,13),1)).unlock(remote.parent_keys)
  f=fields(record);compressed=keys[0].decrypt(one(f['EncryptedData'],2),('History-'+record_id+'-EncryptedData').encode('utf-8'))
  payload=plists.loads(zlib.decompress(compressed));self.assertEqual(payload,{'ClientVersion':3,'Visits':[visit]})
  self.assertEqual(value(f['UUID']),record_id);self.assertEqual(value(f['Version']),1)
  tombstone=history.secure_tombstone(visit['URL'],200.0,'device');remote.connection.calls=[]
  history.Remote.save_batch(remote,'Tombstones',[tombstone],'device',lambda:True)
  record=sub(remote.connection.calls[0][1],1);f=fields(record);record_id=text(sub(sub(record,2),1),1);keys,_=Protection(one(sub(record,13),1)).unlock(remote.parent_keys)
  payload=plists.loads(zlib.decompress(keys[0].decrypt(one(f['EncryptedData'],2),('History-'+record_id+'-EncryptedData').encode('utf-8'))))
  self.assertEqual(payload['Tombstones'][0],tombstone);self.assertEqual(value(f['Version']),2)
  self.assertEqual(tombstone['URLHash'],hashlib.sha512(tombstone['URLSalt']+visit['URL'].encode('utf-8')).digest())
 def test_tombstone_time_and_url_authentication(self):
  visit={'URL':'https://example.invalid/','Title':'','Time':100.0,'HTTPNonGet':False,'LoadSuccessful':True};t=history.secure_tombstone(visit['URL'],150.0,'device')
  remote=WireRemote();remote.tombstones=[{'Salt':t['URLSalt'],'Hash':t['URLHash'],'Start':t['StartTime'],'End':t['EndTime']}]
  self.assertTrue(history.Remote.tombstoned(remote,visit));visit['Time']=151;self.assertFalse(history.Remote.tombstoned(remote,visit));visit['Time']=100;visit['URL']='https://other.invalid/';self.assertFalse(history.Remote.tombstoned(remote,visit))
 def test_current_reuses_verified_tombstone_url_cache(self):
  def visit(url):return {'URL':url,'Title':'','Time':100.0,'HTTPNonGet':False,'LoadSuccessful':True}
  urls=['https://%03d.invalid/'%index for index in range(40)]+['https://z-target.invalid/']
  target=urls[-1];t=history.secure_tombstone(target,150.0,'device')
  remote=WireRemote();remote.visits=[visit(url) for url in urls];remote.tombstones=[{'Salt':t['URLSalt'],'Hash':t['URLHash'],'Start':t['StartTime'],'End':t['EndTime']}]
  cache={};real_sha512=history.hashlib.sha512;calls=[0]
  def counted(value=b''):calls[0]+=1;return real_sha512(value)
  history.hashlib.sha512=counted
  try:
   current=history.Remote.current(remote,0,cache);first=calls[0];calls[0]=0
   repeated=history.Remote.current(remote,0,cache);second=calls[0]
  finally:history.hashlib.sha512=real_sha512
  self.assertNotIn(target,current);self.assertEqual(current,repeated);self.assertEqual(len(cache),1)
  self.assertGreater(first,second);self.assertEqual(second,1)
 def test_snapshot_validation(self):
  directory=tempfile.mkdtemp(prefix='aq-history-test-');previous=(client.STATE,history.STATE,history._local_account,history._local_native,history._local_model)
  try:
   client.STATE=Path(directory);history.STATE=Path(directory);history._local_account=history._local_native=history._local_model=None
   value={'Version':1,'Account':'fixture','DeviceID':'device','Token':'a'*64,'Entries':[{'URL':'https://example.invalid/','Title':'Fixture','Time':123.0,'HTTPNonGet':False,'LoadSuccessful':True}]}
   client.private_write('local-history.plist',plists.dumps(value,fmt=plists.FMT_BINARY));raw,entries,files=history.snapshot('fixture');self.assertEqual(entries['https://example.invalid/']['Time'],123.0);self.assertEqual(files,[]);self.assertIsNone(history.snapshot('other'))
   value['Entries'][0]['URL']='file:///private/fixture';client.private_write('local-history.plist',plists.dumps(value,fmt=plists.FMT_BINARY));self.assertIsNone(history.snapshot('fixture'))
  finally:
   client.STATE,history.STATE,history._local_account,history._local_native,history._local_model=previous;shutil.rmtree(directory)
 def test_aged_baseline_is_not_a_deletion(self):
  directory=tempfile.mkdtemp(prefix='aq-history-state-');saved=[];now=(datetime.datetime.utcnow()-datetime.datetime(2001,1,1)).total_seconds()
  class FakeRemote(object):
   def __init__(self,*unused):self.saved=[];self.unchanged=False;self.acknowledged=set()
   def current(self,cutoff,tombstone_urls=None):return {}
   def save_batch(self,kind,values,device,guard):self.saved.append((kind,values));saved.extend(values)
  previous=(client.STATE,history.STATE,history.Remote,history.client,history.post)
  try:
   client.STATE=Path(directory);history.STATE=Path(directory);history.Remote=FakeRemote;history.client=lambda:object();history.post=lambda name:None
   client.private_write(history.KEY_CACHE,b'key')
   local={'Version':1,'Account':'fixture','DeviceID':'device','Token':'b'*64,'Entries':[]};client.private_write('local-history.plist',plists.dumps(local,fmt=plists.FMT_BINARY))
   state={'Version':1,'Account':'fixture','Base':{'https://old.invalid/':{'URL':'https://old.invalid/','Title':'','Time':now-history.WINDOW-10,'HTTPNonGet':False,'LoadSuccessful':True}}};client.private_write('history-state.plist',plists.dumps(state,fmt=plists.FMT_BINARY))
   result=history.synchronize('fixture',lambda:True);self.assertEqual(result['tombstones'],0);self.assertEqual(saved,[])
  finally:
   client.STATE,history.STATE,history.Remote,history.client,history.post=previous;shutil.rmtree(directory)
 def test_native_tenth_second_rounding_does_not_reupload(self):
  local={'URL':'https://example.invalid/','Title':'Fixture','Time':100.05,'HTTPNonGet':False,'LoadSuccessful':True};cloud=dict(local,Time=100.0)
  self.assertFalse(local['Time']>cloud['Time']+history.TIME_TOLERANCE)
if __name__=='__main__':unittest.main()
