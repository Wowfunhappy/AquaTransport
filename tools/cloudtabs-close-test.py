from __future__ import print_function,unicode_literals
import copy,datetime,os,shutil,sys,tempfile,unittest
sys.path.insert(0,os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),'build','cloudtabs-system'))
import client,close,pcs,plists,publish
from compat import Path,text_type

class CloseRequestTests(unittest.TestCase):
 def setUp(self):
  self.directory=tempfile.mkdtemp(prefix='aquatransport-close-test-');self.previous=client.STATE;client.STATE=Path(self.directory)
  self.snapshot={'Version':2,'Account':'fixture','DeviceID':'11111111-2222-4333-8444-555555555555','DeviceName':'Fixture Mac','LastModified':datetime.datetime(2026,11,25),'Tabs':[{'Title':'One','URL':'https://same.invalid/','Identifier':101},{'Title':'Two','URL':'https://same.invalid/','Identifier':202}]}
  self.owner='259604F9-F0BC-5692-9140-39F9AE038C71'
  self.ids=['26161C20-F4F8-5A74-BE0D-60DDEADE0590','0FBFEF10-0E8C-5254-B696-508C57C94478']
 def tearDown(self):
  client.STATE=self.previous;shutil.rmtree(self.directory)
 def record(self,index=1,**fields):
  values={'DestinationDevice':self.owner,'TabUUID':self.ids[index],'TabURL':self.snapshot['Tabs'][index]['URL']};values.update(fields)
  return {'id':'close-%d'%index,'type':'CloudTabCloseRequest','fields':values}
 def test_exact_duplicate_url_tabs_map_to_distinct_native_identifiers(self):
  queue=close.queued_requests('fixture',self.snapshot,[self.record(0),self.record(1)])
  self.assertEqual(queue['Version'],1);self.assertEqual(queue['Account'],'fixture');self.assertEqual(queue['DeviceID'],self.owner)
  self.assertIsInstance(queue['SnapshotDigest'],text_type)
  self.assertEqual(queue['SnapshotDigest'],'88453214EDE96C0FA7ABE52A5CD8CC7C7C79248EB70D3153495E73D71F96AC38')
  self.assertEqual(queue['Requests'],[
   {'RecordID':'close-0','TabUUID':self.ids[0],'TabURL':'https://same.invalid/','Index':0,'Identifier':101},
   {'RecordID':'close-1','TabUUID':self.ids[1],'TabURL':'https://same.invalid/','Index':1,'Identifier':202}])
 def test_archived_protocol_strings_are_decoded_and_bounded(self):
  record=self.record();record['fields']={key:publish.archive_string(value) for key,value in record['fields'].items()}
  self.assertEqual(close.queued_requests('fixture',self.snapshot,[record])['Requests'][0]['TabUUID'],self.ids[1])
  for field,value in [('DestinationDevice','x'*1025),('TabUUID','x'*1025),('TabURL','x'*131073)]:
   record=self.record(**{field:value})
   self.assertEqual(close.queued_requests('fixture',self.snapshot,[record])['Requests'],[])
  record=self.record();record['fields']['TabURL']=b'not an archive'
  self.assertEqual(close.queued_requests('fixture',self.snapshot,[record])['Requests'],[])
 def test_foreign_malformed_and_mismatched_requests_are_not_actionable(self):
  changes=[
   {'DestinationDevice':'other'},
   {'TabUUID':'AAAAAAAA-BBBB-4CCC-8DDD-EEEEEEEEEEEE'},
   {'TabUUID':'not-a-uuid'},
   {'TabURL':'https://other.invalid/'},
  ]
  for change in changes:
   self.assertEqual(close.queued_requests('fixture',self.snapshot,[self.record(**change)])['Requests'],[])
  malformed=[{}, {'id':'x','type':'CloudTab','fields':self.record()['fields']}, {'id':'x','type':'CloudTabCloseRequest','fields':[]}]
  self.assertEqual(close.queued_requests('fixture',self.snapshot,malformed)['Requests'],[])
 def test_version_one_and_excessive_request_sets_fail_closed(self):
  legacy=copy.deepcopy(self.snapshot);legacy['Version']=1
  for tab in legacy['Tabs']:del tab['Identifier']
  self.assertEqual(close.queued_requests('fixture',legacy,[self.record()])['Requests'],[])
  records=[]
  for index in range(1001):
   record=self.record();record['id']='close-%04d'%index;records.append(record)
  self.assertEqual(close.queued_requests('fixture',self.snapshot,records)['Requests'],[])
 def test_save_queue_is_account_device_and_snapshot_scoped_and_clears_stale_state(self):
  self.assertTrue(close.save_queue('fixture',self.snapshot,[self.record()]))
  saved=plists.loads(client.private_read('close-requests.plist'))
  self.assertEqual(saved,close.queued_requests('fixture',self.snapshot,[self.record()]))
  self.assertFalse(close.save_queue('fixture',self.snapshot,[self.record()]))
  changed=copy.deepcopy(self.snapshot);changed['Tabs'][1]['URL']='https://navigated.invalid/'
  self.assertTrue(close.save_queue('fixture',changed,[self.record()]))
  saved=plists.loads(client.private_read('close-requests.plist'))
  self.assertEqual(saved['Requests'],[]);self.assertNotEqual(saved['SnapshotDigest'],'88453214EDE96C0FA7ABE52A5CD8CC7C7C79248EB70D3153495E73D71F96AC38')
 def test_default_cloudtabs_decryption_includes_close_requests(self):
  self.assertIn('CloudTabCloseRequest',pcs.decrypt_zone.func_defaults[2])

if __name__=='__main__':unittest.main()
