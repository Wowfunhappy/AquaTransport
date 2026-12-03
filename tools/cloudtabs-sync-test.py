from __future__ import print_function,unicode_literals
import datetime,os,shutil,sys,tempfile,unittest,zlib
sys.path.insert(0,os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),'build','cloudtabs-system'))
import bookmarks,client,history,plists,sync
from compat import Path

class CloudFixture(object):
 def __init__(self,account):self.account=account
 def zones(self):return []

class SyncIdentityTests(unittest.TestCase):
 def setUp(self):
  self.directory=tempfile.mkdtemp(prefix='aquatransport-cloudtabs-sync-');self.previous=[]
  self.patch(client,'STATE',Path(self.directory))
  self.patch(sync,'current_account',lambda require_safari=True:'fixture')
  self.patch(sync,'local_snapshot',lambda account:None)
  self.patch(sync,'post',lambda name:None)
  self.patch(bookmarks,'synchronize',lambda account,guard:{'state':'fixture'} if guard() else None)
  self.patch(history,'synchronize',lambda account,guard:{'state':'fixture'} if guard() else None)
 def tearDown(self):
  for obj,name,value in reversed(self.previous):setattr(obj,name,value)
  shutil.rmtree(self.directory)
 def patch(self,obj,name,value):self.previous.append((obj,name,getattr(obj,name)));setattr(obj,name,value)
 def session(self,server='server-fixture',local='fixture'):
  value={'dsid':server,'clientInfo':'fixture','tokens':{'mmeAuthToken':'mme','cloudKitToken':'cloud'},'created':datetime.datetime.utcnow()}
  if local is not None:value['localAccountDSID']=local
  client.private_write('session.plist',plists.dumps(value,fmt=plists.FMT_BINARY));return value
 def test_authorization_preparation_uses_the_local_account_identity(self):
  value=self.session();connection=CloudFixture(value)
  self.assertIs(sync.synchronize(connection,preparing_account='fixture'),connection)
  self.assertEqual(plists.loads(client.private_read('safari-service-keys.plist')),[])
 def test_normal_sync_keeps_server_credentials_for_a_distinct_local_account(self):
  value=self.session();connection=CloudFixture(value)
  self.assertIs(sync.synchronize(connection),connection)
  self.assertEqual(plists.loads(client.private_read('devices.plist'))['Account'],'fixture')
  self.assertEqual(__import__('json').loads(client.private_read('status.json').decode('utf-8'))['state'],'ok')
 def test_legacy_session_uses_dsid_as_the_local_identity(self):
  value=self.session(server='fixture',local=None);connection=CloudFixture(value)
  self.assertIs(sync.synchronize(connection),connection)
 def test_devices_from_records_preserves_url_for_native_safari_policy(self):
  address='data:text/plain,caf\N{LATIN SMALL LETTER E WITH ACUTE}'
  position=zlib.compress(b'{"sortValues":[{"sortValue":1,"changeID":1,"deviceIdentifier":"phone"}]}')
  records=[
   {'id':'phone','type':'CloudTabDevice','fields':{'DeviceName':'Fixture Phone','LastModified':datetime.datetime(2026,12,1)}},
   {'id':'tab','type':'CloudTab','fields':{'Title':'Fixture','URL':address,'OwningDevice':'phone','Position':position}},
  ]
  devices=sync.devices_from_records(records)
  self.assertEqual(len(devices),1)
  self.assertEqual(list(devices.values())[0]['Tabs'],[{'Title':'Fixture','URL':address}])
 def test_close_queue_is_published_before_the_updated_notification(self):
  self.session();events=[]
  self.assertTrue(hasattr(sync,'save_close_queue'))
  self.patch(sync,'save_close_queue',lambda account,snapshot,records:events.append(('queue',account,snapshot,records)) or True)
  self.patch(sync,'save_devices',lambda account,devices:events.append(('devices',account,devices)) or False)
  self.patch(sync,'post',lambda name:events.append(('post',name)))
  sync.synchronize(CloudFixture(self.session()))
  self.assertEqual([event[0] for event in events],['queue','devices','post'])
  self.assertEqual(events[0][1:],('fixture',None,[]))
 def test_local_publication_precedes_close_acknowledgement_and_next_queue(self):
  session=self.session();events=[]
  snapshot={'Version':2,'Account':'fixture','DeviceID':'11111111-2222-4333-8444-555555555555','DeviceName':'Fixture','LastModified':datetime.datetime(2026,12,1),'Tabs':[]}
  zone_id=client.pb((1,client.pb((1,'CloudTabs'))));zone=client.pb((1,zone_id));decoded=[{'id':'close','type':'CloudTabCloseRequest','fields':{}}]
  class Connection(object):
   account=session
   def zones(self):return [zone]
   def records(self,identifier):return [b'raw-record']
  self.assertTrue(hasattr(sync,'acknowledge_close'))
  self.patch(sync,'local_snapshot',lambda account:snapshot)
  self.patch(sync,'decrypt_zone',lambda cache:decoded)
  self.patch(sync,'publish',lambda *args:events.append(('publish',)) or ('owner',True))
  self.patch(sync,'acknowledge_close',lambda *args:events.append(('acknowledge',)) or 1)
  self.patch(sync,'save_close_queue',lambda *args:events.append(('queue',)) or True)
  self.patch(sync,'save_devices',lambda *args:events.append(('devices',)) or False)
  self.patch(sync,'post',lambda name:events.append(('post',)))
  sync.synchronize(Connection(),features=('tabs',))
  self.assertEqual([event[0] for event in events],['publish','acknowledge','queue','devices','post'])

if __name__=='__main__':unittest.main()
