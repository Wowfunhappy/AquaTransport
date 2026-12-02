"""Validate authenticated Safari remote-close records and publish native work."""
from __future__ import absolute_import,division,print_function,unicode_literals
import datetime,hashlib,struct,uuid
import plists
from compat import binary_type,text_type,MissingFile
from client import private_read,private_write
from keychain import unarchive
from publish import device_id,has_native_tab_ids,tab_ids

MAX_REQUESTS=1000

def _text(value,limit):
    if isinstance(value,binary_type):value=unarchive(value)
    if not isinstance(value,text_type) or not value or len(value)>limit:raise ValueError('Invalid Safari close string')
    return value

def _pack_text(digest,value):
    value=value.encode('utf-8')
    digest.update(struct.pack(b'>I',len(value)));digest.update(value)

def snapshot_digest(value):
    """Hash the exact fields which bind a queue index to a native tab map."""
    digest=hashlib.sha256();digest.update(b'AQSafariCloseSnapshot\0')
    digest.update(struct.pack(b'>I',value['Version']))
    for name in ('Account','DeviceID','DeviceName'):_pack_text(digest,value[name])
    when=value['LastModified']-datetime.datetime(2001,1,1)
    micros=when.days*86400000000+when.seconds*1000000+when.microseconds
    digest.update(struct.pack(b'>q',micros));digest.update(struct.pack(b'>I',len(value['Tabs'])))
    for tab in value['Tabs']:
        digest.update(struct.pack(b'>I',tab['Identifier']))
        _pack_text(digest,tab['Title']);_pack_text(digest,tab['URL'])
    return text_type(digest.hexdigest().upper())

def _empty(account,value=None):
    try:owner=device_id(value) if value else ''
    except (KeyError,TypeError,ValueError):owner=''
    return {'Version':1,'Account':account,'DeviceID':owner,'SnapshotDigest':'','Requests':[]}

def queued_requests(account,value,records):
    output=_empty(account,value)
    if not isinstance(account,text_type) or not account or not isinstance(value,dict) or value.get('Account')!=account or not has_native_tab_ids(value):return output
    try:
        owner=device_id(value);ids=tab_ids(value);digest=snapshot_digest(value)
    except (KeyError,TypeError,ValueError,OverflowError):return output
    output.update(DeviceID=owner,SnapshotDigest=digest)
    if not isinstance(records,list) or len(records)>10000:return output
    by_uuid={name:index for index,name in enumerate(ids)}
    result=[];seen=set()
    for record in records:
        try:
            if not isinstance(record,dict) or record.get('type')!='CloudTabCloseRequest':continue
            record_id=_text(record.get('id'),1024);fields=record.get('fields')
            if not isinstance(fields,dict):continue
            destination=_text(fields.get('DestinationDevice'),1024)
            tab_uuid=text_type(uuid.UUID(_text(fields.get('TabUUID'),1024))).upper()
            url=_text(fields.get('TabURL'),131072)
            index=by_uuid.get(tab_uuid)
            if destination!=owner or index is None or value['Tabs'][index]['URL']!=url or record_id in seen:continue
            seen.add(record_id);result.append({'RecordID':record_id,'TabUUID':tab_uuid,'TabURL':url,'Index':index,'Identifier':value['Tabs'][index]['Identifier']})
            if len(result)>MAX_REQUESTS:return dict(output,Requests=[])
        except (KeyError,TypeError,ValueError,UnicodeError,OverflowError):continue
    output['Requests']=result
    return output

def save_queue(account,value,records):
    output=queued_requests(account,value,records)
    try:
        if plists.loads(private_read('close-requests.plist'))==output:return False
    except (MissingFile,ValueError,UnicodeError):pass
    encoded=plists.dumps(output,fmt=plists.FMT_BINARY)
    if len(encoded)>4*1024*1024:raise ValueError('Safari close queue exceeds size limit')
    private_write('close-requests.plist',encoded)
    return True
