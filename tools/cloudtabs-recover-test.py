from __future__ import print_function,unicode_literals
import base64,os,sys,unittest
sys.path.insert(0,os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),'build','cloudtabs-system'))
import plists,recover


def metadata(label,name):
 return {'label':label,'metadata':base64.b64encode(plists.dumps({'ClientMetadata':{'device_name':name}},fmt=plists.FMT_BINARY)).decode('ascii')}


class RecoveryCandidateTests(unittest.TestCase):
 def select(self,records,bottles):
  self.assertTrue(hasattr(recover,'select_recovery_candidate'))
  return recover.select_recovery_candidate({'metadataList':records},bottles)
 def test_multiple_viable_bottles_use_server_preferred_first(self):
  bottles=[{1:[b'preferred']},{1:[b'other']},{1:[b'third']}]
  records=[metadata('other','Other Mac'),metadata('third','iPad'),metadata('preferred','Preferred iPhone')]
  bottle,details=self.select(records,bottles)
  self.assertIs(bottle,bottles[0])
  self.assertEqual(details['ClientMetadata']['device_name'],'Preferred iPhone')
 def test_no_matching_viable_bottle_is_rejected(self):
  with self.assertRaises(RuntimeError):self.select([metadata('orphan','Old Mac')],[{1:[b'viable']}])
 def test_malformed_unused_bottle_cannot_block_preferred_candidate(self):
  bottles=[{1:[b'preferred']},{1:[b'unused']}]
  records=[metadata('preferred','Preferred iPhone'),{'label':'unused','metadata':'not-base64'}]
  bottle,details=self.select(records,bottles)
  self.assertIs(bottle,bottles[0])
  self.assertEqual(details['ClientMetadata']['device_name'],'Preferred iPhone')


if __name__=='__main__':unittest.main()
