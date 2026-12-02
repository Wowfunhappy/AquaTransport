from __future__ import print_function,unicode_literals
import copy,datetime,os,shutil,sys,tempfile,unittest
sys.path.insert(0,os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),'build','cloudtabs-system'))
import client,close,pcs,plists,publish
from compat import Path,text_type
from client import pb,parse,sub,text

class CloseRequestTests(unittest.TestCase):
 def setUp(self):
  self.directory=tempfile.mkdtemp(prefix='aquatransport-close-test-');self.previous=client.STATE;client.STATE=Path(self.directory)
  self.snapshot={'Version':2,'Account':'fixture','DeviceID':'11111111-2222-4333-8444-555555555555','DeviceName':'Fixture Mac','LastModified':datetime.datetime(2026,11,25),'Tabs':[{'Title':'One','URL':'https://same.invalid/','Identifier':101},{'Title':'Two','URL':'https://same.invalid/','Identifier':202}]}
  self.owner='259604F9-F0BC-5692-9140-39F9AE038C71'
  self.ids=['26161C20-F4F8-5A74-BE0D-60DDEADE0590','0FBFEF10-0E8C-5254-B696-508C57C94478']
  self.zone_id=pb((1,pb((1,'CloudTabs'),(2,6))),(2,pb((1,'fixture-owner'),(2,7))));self.raw_zone=pb((1,self.zone_id));self.deleted=[]
 def tearDown(self):
  client.STATE=self.previous;shutil.rmtree(self.directory)
 def record(self,index=1,**fields):
  values={'DestinationDevice':self.owner,'TabUUID':self.ids[index],'TabURL':self.snapshot['Tabs'][index]['URL']};values.update(fields)
  return {'id':'close-%d'%index,'type':'CloudTabCloseRequest','fields':values}
 def raw_record(self,record_id='close-1',kind='CloudTabCloseRequest'):
  return pb((2,publish.identifier(record_id,self.zone_id)),(3,pb((1,kind))))
 def acknowledgement(self):
  return {'Version':1,'Account':'fixture','DeviceID':self.owner,'Acknowledgements':[{'RecordID':'close-1','TabUUID':self.ids[1],'TabURL':'https://same.invalid/','Identifier':202}]}
 def delete_tab_record(self,identifier):self.deleted.append(text(sub(parse(identifier),1),1))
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
 def test_acknowledge_deletes_only_an_exact_current_authenticated_request(self):
  client.private_write('close-ack.plist',plists.dumps(self.acknowledgement(),fmt=plists.FMT_BINARY))
  record=self.record();self.assertEqual(close.acknowledge(self,self.raw_zone,[self.raw_record()],[record],'fixture',self.snapshot,lambda:True),1)
  self.assertEqual(self.deleted,['close-1'])
  self.assertEqual(plists.loads(client.private_read('close-ack.plist'))['Acknowledgements'],[])
 def test_acknowledge_replaces_valid_state_from_previous_native_device(self):
  previous=self.acknowledgement();previous['DeviceID']='AAAAAAAA-BBBB-4CCC-8DDD-EEEEEEEEEEEE'
  client.private_write('close-ack.plist',plists.dumps(previous,fmt=plists.FMT_BINARY))
  self.assertEqual(close.acknowledge(self,self.raw_zone,[self.raw_record()],[self.record()],'fixture',self.snapshot,lambda:True),0)
  self.assertEqual(self.deleted,[])
  self.assertEqual(plists.loads(client.private_read('close-ack.plist')),
   {'Version':1,'Account':'fixture','DeviceID':self.owner,'Acknowledgements':[]})
 def test_acknowledge_does_not_replace_malformed_state_from_previous_device(self):
  previous=self.acknowledgement();previous['DeviceID']='AAAAAAAA-BBBB-4CCC-8DDD-EEEEEEEEEEEE';del previous['Acknowledgements'][0]['Identifier']
  encoded=plists.dumps(previous,fmt=plists.FMT_BINARY);client.private_write('close-ack.plist',encoded)
  with self.assertRaises(ValueError):close.acknowledge(self,self.raw_zone,[self.raw_record()],[self.record()],'fixture',self.snapshot,lambda:True)
  self.assertEqual(client.private_read('close-ack.plist'),encoded)
 def test_acknowledge_does_not_replace_malformed_stale_scope(self):
  def extra(value):value['Extra']='unexpected'
  def boolean_version(value):value['Version']=True
  def archived_account(value):value['Account']=publish.archive_string(value['Account'])
  def archived_device(value):value['DeviceID']=publish.archive_string(value['DeviceID'])
  for mutate in (extra,boolean_version,archived_account,archived_device):
   previous=self.acknowledgement();previous['DeviceID']='AAAAAAAA-BBBB-4CCC-8DDD-EEEEEEEEEEEE';mutate(previous)
   encoded=plists.dumps(previous,fmt=plists.FMT_BINARY);client.private_write('close-ack.plist',encoded)
   with self.assertRaises(ValueError):close.acknowledge(self,self.raw_zone,[self.raw_record()],[self.record()],'fixture',self.snapshot,lambda:True)
   self.assertEqual(client.private_read('close-ack.plist'),encoded)
 def test_acknowledge_retains_foreign_malformed_or_mismatched_records(self):
  original=self.acknowledgement();client.private_write('close-ack.plist',plists.dumps(original,fmt=plists.FMT_BINARY))
  for record in [self.record(DestinationDevice='other'),self.record(TabUUID=self.ids[0]),self.record(TabURL='https://other.invalid/'),{'id':'close-1','type':'CloudTabCloseRequest','fields':[]}]:
   self.deleted=[];self.assertEqual(close.acknowledge(self,self.raw_zone,[self.raw_record()],[record],'fixture',self.snapshot,lambda:True),0)
   self.assertEqual(self.deleted,[]);self.assertEqual(plists.loads(client.private_read('close-ack.plist')),original)
 def test_acknowledge_retries_failed_delete_and_prunes_already_missing_request(self):
  original=self.acknowledgement();client.private_write('close-ack.plist',plists.dumps(original,fmt=plists.FMT_BINARY))
  def fail(identifier):raise RuntimeError('synthetic delete failure')
  self.delete_tab_record=fail
  with self.assertRaises(RuntimeError):close.acknowledge(self,self.raw_zone,[self.raw_record()],[self.record()],'fixture',self.snapshot,lambda:True)
  self.assertEqual(plists.loads(client.private_read('close-ack.plist')),original)
  self.delete_tab_record=lambda identifier:self.deleted.append(identifier)
  self.assertEqual(close.acknowledge(self,self.raw_zone,[],[],'fixture',self.snapshot,lambda:True),0)
  self.assertEqual(plists.loads(client.private_read('close-ack.plist'))['Acknowledgements'],[])
 def test_acknowledge_guard_prevents_cloud_and_local_mutation(self):
  original=self.acknowledgement();client.private_write('close-ack.plist',plists.dumps(original,fmt=plists.FMT_BINARY))
  with self.assertRaises(RuntimeError):close.acknowledge(self,self.raw_zone,[self.raw_record()],[self.record()],'fixture',self.snapshot,lambda:False)
  self.assertEqual(self.deleted,[]);self.assertEqual(plists.loads(client.private_read('close-ack.plist')),original)

if __name__=='__main__':unittest.main()
