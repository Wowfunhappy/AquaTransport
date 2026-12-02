"""Validate authenticated Safari remote-close records and publish native work."""
from __future__ import absolute_import,division,print_function,unicode_literals
import datetime,hashlib,struct,uuid
import plists
from compat import binary_type,text_type,integer_types,MissingFile
from client import private_read,private_write,parse,one,sub,text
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

def _decoded_request(record):
    try:
        if not isinstance(record,dict) or record.get('type')!='CloudTabCloseRequest':return None
        record_id=_text(record.get('id'),1024);fields=record.get('fields')
        if not isinstance(fields,dict):return None
        destination=_text(fields.get('DestinationDevice'),1024)
        tab_uuid=text_type(uuid.UUID(_text(fields.get('TabUUID'),1024))).upper()
        url=_text(fields.get('TabURL'),131072)
        return record_id,destination,tab_uuid,url
    except (KeyError,TypeError,ValueError,UnicodeError,OverflowError):return None

def _acknowledgements(account,value):
    try:stored=plists.loads(private_read('close-ack.plist'))
    except MissingFile:return None,None,False
    owner=device_id(value) if isinstance(value,dict) and value.get('Account')==account and has_native_tab_ids(value) else None
    items=stored.get('Acknowledgements') if isinstance(stored,dict) else None
    version=stored.get('Version') if isinstance(stored,dict) else None
    if not isinstance(stored,dict) or set(stored)!=set(['Version','Account','DeviceID','Acknowledgements']) or isinstance(version,bool) or not isinstance(version,integer_types) or version!=1 or owner is None or not isinstance(items,list) or len(items)>1000:
        raise ValueError('Invalid Safari close acknowledgement scope')
    stored_account=stored.get('Account');stored_owner=stored.get('DeviceID')
    if not isinstance(stored_account,text_type) or not stored_account or len(stored_account)>1024 or not isinstance(stored_owner,text_type) or not stored_owner or len(stored_owner)>1024:raise ValueError('Invalid Safari close acknowledgement scope')
    if text_type(uuid.UUID(stored_owner)).upper()!=stored_owner:raise ValueError('Invalid Safari close acknowledgement scope')
    records=set();result=[]
    for item in items:
        if not isinstance(item,dict) or set(item)!=set(['RecordID','TabUUID','TabURL','Identifier']):raise ValueError('Invalid Safari close acknowledgement')
        record=_text(item['RecordID'],1024);tab_uuid=text_type(uuid.UUID(_text(item['TabUUID'],1024))).upper();url=_text(item['TabURL'],131072);identifier=item['Identifier']
        if record in records or tab_uuid!=item['TabUUID'] or isinstance(identifier,bool) or not isinstance(identifier,integer_types) or not 0<identifier<=0xffffffff:
            raise ValueError('Invalid Safari close acknowledgement')
        records.add(record);result.append(dict(item))
    stale=stored_account!=account or stored_owner!=owner
    return ({'Version':1,'Account':account,'DeviceID':owner,'Acknowledgements':[]} if stale else stored),([] if stale else result),stale

def acknowledge(client,raw_zone,raw_records,decoded,account,value,guard):
    stored,items,stale=_acknowledgements(account,value)
    if stored is None:return 0
    if stale:
        if not guard():raise RuntimeError('Safari account disabled or changed during close acknowledgement')
        private_write('close-ack.plist',plists.dumps(stored,fmt=plists.FMT_BINARY));return 0
    zone=parse(raw_zone);zone_id=parse(one(zone,1));raw_by_id={};unsafe=set()
    for raw in raw_records:
        try:
            record=parse(raw)
            if text(sub(record,3),1)!='CloudTabCloseRequest':continue
            raw_identifier=one(record,2);identifier=parse(raw_identifier);record_id=_text(text(sub(identifier,1),1),1024)
            if sub(identifier,2)!=zone_id or record_id in raw_by_id:unsafe.add(record_id);continue
            raw_by_id[record_id]=raw_identifier
        except (KeyError,TypeError,ValueError,UnicodeError,OverflowError):continue
    decoded_by_id={};decoded_unsafe=set()
    for record in decoded:
        request=_decoded_request(record)
        if request is None:continue
        if request[0] in decoded_by_id:decoded_unsafe.add(request[0])
        else:decoded_by_id[request[0]]=request
    remaining=[];deleted=0;changed=False
    for item in items:
        record_id=item['RecordID']
        if record_id not in raw_by_id:
            changed=True;continue
        request=decoded_by_id.get(record_id)
        expected=(record_id,stored['DeviceID'],item['TabUUID'],item['TabURL'])
        if record_id in unsafe or record_id in decoded_unsafe or request!=expected:
            remaining.append(item);continue
        if not guard():raise RuntimeError('Safari account disabled or changed during close acknowledgement')
        client.delete_tab_record(raw_by_id[record_id]);deleted+=1;changed=True
    if changed:
        if not guard():raise RuntimeError('Safari account disabled or changed during close acknowledgement')
        output=dict(stored);output['Acknowledgements']=remaining
        private_write('close-ack.plist',plists.dumps(output,fmt=plists.FMT_BINARY))
    return deleted
