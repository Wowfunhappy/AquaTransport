"""Event-driven, account-scoped Safari History CloudKit bridge."""
from __future__ import absolute_import,division,print_function,unicode_literals
import datetime,hashlib,json,os,re,struct,uuid,zlib
import plists
from compat import binary_type,text_type,integer_types,MissingFile,urlsplit
from client import CloudKit,CloudError,parse,sub,text,one,pb,private_read,private_write,STATE
from pcs import service_key_for_zone,Protection,decrypt_zone,create_record_protection
from publish import identifier
from events import post

CONTAINER='com.apple.SafariShared.History'
BUNDLE='com.apple.Safari'
KEY_CACHE='history-service-keys.plist'
CLOUD_CACHE='history-cloud-cache.plist'
CLOUD_CACHE_PREFIX='history-cloud-cache-'
CLOUD_CACHE_BUCKETS=32
STATE_FILE='history-state.plist'
STATE_JOURNAL='history-state-journal.plist'
WINDOW=30*24*60*60
DISTANT_PAST=-63114076800.0
TOMBSTONE_ATTRIBUTES=66049
TIME_TOLERANCE=0.11

def visit_changed(visit,previous):
    return previous is None or visit['Time']>previous['Time']+TIME_TOLERANCE or (
        abs(visit['Time']-previous['Time'])<=TIME_TOLERANCE and visit['Title']!=previous['Title'])

def validated_tombstone_urls(value):
    if not isinstance(value,dict) or len(value)>100000:return {}
    return {identifier:url for identifier,url in value.items()
            if isinstance(identifier,text_type) and len(identifier)==64 and
               isinstance(url,text_type) and 0<len(url)<=131072}

def tombstone_identifier(tombstone):
    return text_type(hashlib.sha256(tombstone['Salt']+tombstone['Hash']).hexdigest())

def client():return CloudKit(CONTAINER,BUNDLE)

def history_zone(connection):
    zones=[raw for raw in connection.zones() if text(sub(parse(one(parse(raw),1)),1),1)=='History']
    if len(zones)!=1:raise RuntimeError('Expected one Safari History zone')
    return zones[0]

def prepare_keys():
    connection=client();zone=parse(history_zone(connection))
    service=service_key_for_zone(zone,KEY_CACHE)
    _,private=Protection(one(sub(zone,3),1)).unlock(service)
    if not private and 6 not in zone:raise RuntimeError('Safari History zone has no record-protection keys')

def validate_visit(value):
    if not isinstance(value,dict) or not isinstance(value.get('URL'),text_type) or not value['URL'] or len(value['URL'])>131072:return None
    if urlsplit(value['URL']).scheme.lower() not in ('http','https','ftp'):return None
    title=value.get('Title','')
    if not isinstance(title,text_type) or len(title)>65536:return None
    when=value.get('VisitTime')
    if not isinstance(when,integer_types+(float,)) or not -1e12<when<1e12:return None
    result={'URL':value['URL'],'Title':title,'Time':float(when),'HTTPNonGet':bool(value.get('HTTPNonGet')),'LoadSuccessful':bool(value.get('LoadSuccessful',True))}
    return result

def validate_tombstone(value):
    if not isinstance(value,dict):return None
    salt=value.get('URLSalt');digest=value.get('URLHash');start=value.get('StartTime');end=value.get('EndTime')
    if not isinstance(salt,binary_type) or len(salt)!=64 or not isinstance(digest,binary_type) or len(digest)!=64:return None
    if not isinstance(start,integer_types+(float,)) or not isinstance(end,integer_types+(float,)) or not -1e12<start<=end<1e12:return None
    return {'Salt':salt,'Hash':digest,'Start':float(start),'End':float(end)}

def decode_batch(record):
    if not isinstance(record,dict) or record.get('type') not in ('Visits','Tombstones') or not isinstance(record.get('id'),text_type):
        raise ValueError('Invalid Safari History record')
    kind=record['type'];fields=record.get('fields',{})
    if fields.get('Version') not in ((1,) if kind=='Visits' else (2,)):raise ValueError('Unsupported Safari History record version')
    data=fields.get('EncryptedData')
    if not isinstance(data,binary_type) or len(data)>4*1024*1024:raise ValueError('Invalid Safari History payload')
    inflater=zlib.decompressobj();sentinel=b'AQ-END';plain=inflater.decompress(data+sentinel,8*1024*1024+1)
    if len(plain)>8*1024*1024 or inflater.unused_data!=sentinel:raise ValueError('Invalid Safari History compression')
    payload=plists.loads(plain);values=payload.get(kind) if isinstance(payload,dict) and payload.get('ClientVersion')==3 else None
    if not isinstance(values,list) or len(values)>10000:raise ValueError('Invalid Safari History batch')
    validator=validate_visit if kind=='Visits' else validate_tombstone;checked=[]
    for value in values:
        item=validator(value)
        if item is None:raise ValueError('Invalid Safari History entry')
        checked.append(item)
    return {'id':record['id'],'type':kind,'values':checked}

def record_name(identifier):
    if not isinstance(identifier,binary_type):raise ValueError('Invalid History record identifier')
    name=text(sub(parse(identifier),1),1)
    if not isinstance(name,text_type) or not name or len(name)>1024:raise ValueError('Invalid History record name')
    return name

def cache_bucket(name):return int(hashlib.sha256(name.encode('utf-8')).hexdigest()[:8],16)%CLOUD_CACHE_BUCKETS

def validate_cached_batch(value):
    name=value.get('id') if isinstance(value,dict) else None;kind=value.get('type') if isinstance(value,dict) else None;items=value.get('values') if isinstance(value,dict) else None
    if not isinstance(name,text_type) or not name or len(name)>1024 or kind not in ('Visits','Tombstones') or not isinstance(items,list) or len(items)>10000:
        raise ValueError('Invalid decoded History cache')
    validator=validate_visit if kind=='Visits' else validate_tombstone;checked=[]
    for item in items:
        normalized=validator({'URL':item.get('URL'),'Title':item.get('Title',''),'VisitTime':item.get('Time'),'HTTPNonGet':item.get('HTTPNonGet'),'LoadSuccessful':item.get('LoadSuccessful',True)}) if kind=='Visits' and isinstance(item,dict) else validator({'URLSalt':item.get('Salt'),'URLHash':item.get('Hash'),'StartTime':item.get('Start'),'EndTime':item.get('End')}) if kind=='Tombstones' and isinstance(item,dict) else None
        if normalized is None:raise ValueError('Invalid cached History batch')
        checked.append(normalized)
    result={'id':name,'type':kind,'values':checked}
    if 'Modified' in value:
        modified=value['Modified']
        if isinstance(modified,bool) or not isinstance(modified,integer_types+(float,)) or not -1e12<modified<1e12:raise ValueError('Invalid History record modification date')
        result['Modified']=modified
    return result

def cleanup_cache_chunks(keep):
    for item in STATE.iterdir():
        name=item.name
        if name.startswith(CLOUD_CACHE_PREFIX) and name.endswith('.plist') and name!=CLOUD_CACHE and name not in keep:
            try:item.unlink()
            except MissingFile:pass

def cache_manifest(account,zone_id):
    cache=plists.loads(private_read(CLOUD_CACHE))
    if not isinstance(cache,dict) or cache.get('Version')!=1 or cache.get('Account')!=account or cache.get('Zone')!=zone_id:
        raise ValueError('History cloud cache identity mismatch')
    token=cache.get('Token');bucket_files=cache.get('Buckets')
    if not isinstance(token,binary_type) or not token or len(token)>65536 or not isinstance(bucket_files,dict) or len(bucket_files)>CLOUD_CACHE_BUCKETS:
        raise ValueError('Invalid History cloud cache')
    for bucket_text,filename in bucket_files.items():
        if not isinstance(bucket_text,text_type) or not bucket_text.isdigit() or not isinstance(filename,text_type) or not re.match(r'^history-cloud-cache-[0-9a-f]{32}-%s\.plist$'%bucket_text,filename):raise ValueError('Invalid History cache chunk name')
        if not 0<=int(bucket_text)<CLOUD_CACHE_BUCKETS:raise ValueError('Invalid History cache bucket')
    return token,bucket_files

def load_cache_batches(bucket_files,only=None):
    batches_by_name={}
    for bucket_text,filename in bucket_files.items():
        bucket=int(bucket_text)
        if only is not None and bucket not in only:continue
        chunk=plists.loads(private_read(filename));values=chunk.get('Batches') if isinstance(chunk,dict) and chunk.get('Version')==1 and chunk.get('Bucket')==bucket else None
        if not isinstance(values,list) or len(values)>10000:raise ValueError('Invalid History cache chunk')
        for raw in values:
            value=validate_cached_batch(raw);name=value['id']
            if name in batches_by_name or cache_bucket(name)!=bucket:raise ValueError('Invalid bucketed History batch')
            batches_by_name[name]=value
    if len(batches_by_name)>10000:raise ValueError('History cloud cache is too large')
    return batches_by_name

def cached_records(connection,raw_zone,account,require_snapshot=False,known_records=None):
    zone=parse(raw_zone);zone_id=one(zone,1);token=None;batches_by_name={};bucket_files={};loaded=False
    try:
        token,bucket_files=cache_manifest(account,zone_id);loaded=True
    except (MissingFile,ValueError):
        token=None;batches_by_name={};bucket_files={};loaded=False
    try:events,next_token=connection.record_changes(zone_id,token)
    except CloudError as error:
        if token is None or 21 not in (error.client,error.server):raise
        token=None;batches_by_name={};bucket_files={};loaded=False
        events,next_token=connection.record_changes(zone_id)
    if loaded and not events and not require_snapshot:return None,set()
    event_names={record_name(identifier) for identifier,value in events}
    acknowledged=event_names if loaded and events and all(value is not None and record_name(identifier) in (known_records or ()) for identifier,value in events) else set()
    if loaded:
        try:batches_by_name=load_cache_batches(bucket_files,{cache_bucket(name) for name in event_names} if acknowledged else None)
        except (MissingFile,ValueError):
            token=None;batches_by_name={};bucket_files={};loaded=False
            events,next_token=connection.record_changes(zone_id)
    changed_by_name={};touched=set(range(CLOUD_CACHE_BUCKETS)) if not loaded else set()
    for identifier,value in events:
        name=record_name(identifier);touched.add(cache_bucket(name));batches_by_name.pop(name,None)
        if value is None:
            changed_by_name.pop(name,None)
        else:
            changed_by_name[name]=value
    changed=[changed_by_name[name] for name in sorted(changed_by_name)];changed_names=set(changed_by_name)
    if changed:
        for record in decrypt_zone({'zone':raw_zone,'records':changed},cache_name=KEY_CACHE,record_types=('Visits','Tombstones')):
            value=decode_batch(record);name=value['id']
            if name not in changed_names:raise ValueError('History change decrypted to an unexpected record')
            # CloudKit Record.timeStatistics.modification.time orders title
            # updates to the same visit independently of random record UUIDs.
            modified=one(sub(sub(parse(changed_by_name[name]),5),2),1)
            if modified is not None:
                if not isinstance(modified,binary_type) or len(modified)!=8:raise ValueError('Invalid History record modification date')
                value['Modified']=struct.unpack(b'<d',modified)[0]
                value=validate_cached_batch(value)
            batches_by_name[name]=value
    if not loaded or events or next_token!=token:
        generation=uuid.uuid4().hex;next_files=dict(bucket_files)
        for bucket in touched:
            values=[batches_by_name[name] for name in sorted(batches_by_name) if cache_bucket(name)==bucket];key=text_type(bucket)
            if values:
                filename='%s%s-%d.plist'%(CLOUD_CACHE_PREFIX,generation,bucket)
                private_write(filename,plists.dumps({'Version':1,'Bucket':bucket,'Batches':values},fmt=plists.FMT_BINARY));next_files[key]=filename
            else:next_files.pop(key,None)
        output={'Version':1,'Account':account,'Zone':zone_id,'Token':next_token,'Buckets':next_files}
        private_write(CLOUD_CACHE,plists.dumps(output,fmt=plists.FMT_BINARY));cleanup_cache_chunks(set(next_files.values()))
    return (None if acknowledged and not require_snapshot else [batches_by_name[name] for name in sorted(batches_by_name)]),acknowledged

class Remote(object):
    def __init__(self,connection,account,require_snapshot=False,known_records=None):
        self.connection=connection;self.raw_zone=history_zone(connection);self.zone=parse(self.raw_zone);self.zone_id=one(self.zone,1)
        service=service_key_for_zone(self.zone,KEY_CACHE);_,self.parent_keys=Protection(one(sub(self.zone,3),1)).unlock(service)
        if not self.parent_keys:raise RuntimeError('Safari History has no per-record protection key')
        batches,self.acknowledged=cached_records(connection,self.raw_zone,account,require_snapshot,known_records);self.unchanged=batches is None
        self.visits=[];self.tombstones=[]
        for batch in sorted(batches or (),key=lambda item:(item.get('Modified',0),item['id'])):
            (self.visits if batch['type']=='Visits' else self.tombstones).extend(batch['values'])

    def tombstoned(self,visit):
        encoded=visit['URL'].encode('utf-8')
        for tombstone in self.tombstones:
            if tombstone['Start']<=visit['Time']<=tombstone['End'] and hashlib.sha512(tombstone['Salt']+encoded).digest()==tombstone['Hash']:return True
        return False

    def current(self,cutoff,tombstone_urls=None):
        # A History tombstone authenticates its URL as SHA-512(salt || URL).
        # Resolving that opaque hash by trying every URL is necessarily O(T*U),
        # but the answer is immutable and previous code repeated all of that
        # work on every native event.  Retain the resolved URL and verify a
        # cached answer with one hash before using it.
        tombstone_urls=tombstone_urls if tombstone_urls is not None else {}
        eligible=[visit for visit in self.visits if visit['Time']>=cutoff]
        candidates=sorted({visit['URL'] for visit in eligible})
        encoded={url:url.encode('utf-8') for url in candidates};intervals={};active=set()
        latest=max(visit['Time'] for visit in eligible) if eligible else cutoff
        for tombstone in self.tombstones:
            if tombstone['End']<cutoff:continue
            identifier=tombstone_identifier(tombstone);active.add(identifier)
            if tombstone['Start']>latest:continue
            url=tombstone_urls.get(identifier)
            if url not in encoded or hashlib.sha512(tombstone['Salt']+encoded[url]).digest()!=tombstone['Hash']:
                url=None
                for candidate in candidates:
                    if hashlib.sha512(tombstone['Salt']+encoded[candidate]).digest()==tombstone['Hash']:
                        url=candidate;tombstone_urls[identifier]=url;break
            if url is not None:intervals.setdefault(url,[]).append((tombstone['Start'],tombstone['End']))
        for identifier in list(tombstone_urls):
            if identifier not in active:del tombstone_urls[identifier]
        result={}
        for visit in self.visits:
            if visit['Time']<cutoff or any(start<=visit['Time']<=end for start,end in intervals.get(visit['URL'],())):continue
            old=result.get(visit['URL'])
            if old is None or visit['Time']>old['Time']+TIME_TOLERANCE or abs(visit['Time']-old['Time'])<=TIME_TOLERANCE:result[visit['URL']]=visit
        return result

    def save_batch(self,kind,values,device,guard):
        if kind not in ('Visits','Tombstones') or not values:return
        record_id=text_type(uuid.uuid4()).upper();payload=plists.dumps({'ClientVersion':3,kind:values},fmt=plists.FMT_BINARY)
        compressed=zlib.compress(payload)
        protection,key=create_record_protection(self.parent_keys[0]);tag=hashlib.sha1(protection).hexdigest().upper()
        aad=('History-'+record_id+'-EncryptedData').encode('utf-8');encrypted=key.encrypt(compressed,aad)
        def field(name,value):return pb((1,pb((1,name))),(2,value))
        record=pb((2,identifier(record_id,self.zone_id)),(3,pb((1,kind))),(7,field('UUID',pb((1,3),(7,record_id)))),(7,field('Version',pb((1,7),(4,1 if kind=='Visits' else 2)))),(7,field('EncryptedData',pb((1,20),(2,encrypted),(13,1)))),(13,pb((1,protection),(2,tag))),(24,key.identifier()[:4]))
        request=pb((1,record),(2,1),(6,2),(7,text(sub(self.zone,3),2)))
        if not guard():raise RuntimeError('Safari account changed during History upload')
        self.connection.perform(210,request,'/ckdatabase/api/client/record/save','CKDModifyRecordsOperation')
        return record_id

_local_account=None
_local_native=None
_local_model=None

def snapshot(account,state=None):
    global _local_account,_local_native,_local_model
    files=sorted(item for item in STATE.iterdir() if re.match(r'^history-local-[0-9A-Fa-f-]{36}\.plist$',item.name))
    try:metadata=plists.loads(private_read('local-history-meta.plist'))
    except MissingFile:metadata=None
    reload_model=_local_account!=account or _local_model is None
    if reload_model:
        try:value=plists.loads(private_read('local-history.plist'))
        except MissingFile:return None
    elif isinstance(metadata,dict) and metadata.get('Incremental') is True:
        value=metadata
    else:
        try:value=plists.loads(private_read('local-history.plist'))
        except MissingFile:return None
        reload_model=True
    if not isinstance(value,dict) or value.get('Version')!=1 or value.get('Account')!=account:return None
    if not isinstance(value.get('DeviceID'),text_type) or not value['DeviceID'] or not isinstance(value.get('Token'),text_type) or len(value['Token'])!=64:return None
    if reload_model:
        entries=value.get('Entries');base=state.get('Base') if isinstance(state,dict) else None
        result=dict(base) if isinstance(base,dict) else {}
        if not isinstance(entries,list) or len(entries)>10000:return None
        for entry in entries:
            checked=validate_visit({'URL':entry.get('URL'),'Title':entry.get('Title',''),'VisitTime':entry.get('Time'),'HTTPNonGet':entry.get('HTTPNonGet'),'LoadSuccessful':entry.get('LoadSuccessful',True)}) if isinstance(entry,dict) else None
            if checked is None:return None
            old=result.get(checked['URL'])
            if visit_changed(checked,old):result[checked['URL']]=checked
        _local_account=account;_local_model=result
    for path in files:
        event=plists.loads(private_read(path.name));add=event.get('Add') if isinstance(event,dict) and event.get('Version')==1 and event.get('Account')==account else None;remove=event.get('Remove') if isinstance(event,dict) else None
        if not isinstance(add,list) or len(add)>10000 or not isinstance(remove,list) or len(remove)>10000:raise ValueError('Invalid native History delta')
        for entry in add:
            checked=validate_visit({'URL':entry.get('URL'),'Title':entry.get('Title',''),'VisitTime':entry.get('Time'),'HTTPNonGet':entry.get('HTTPNonGet'),'LoadSuccessful':entry.get('LoadSuccessful',True)}) if isinstance(entry,dict) else None
            if checked is None:raise ValueError('Invalid native History addition')
            old=_local_model.get(checked['URL'])
            if old is None or checked['Time']>=old['Time']:_local_model[checked['URL']]=checked
        for url in remove:
            if not isinstance(url,text_type) or not url or len(url)>131072:raise ValueError('Invalid native History removal')
            _local_model.pop(url,None)
    _local_native={'Version':1,'Account':account,'DeviceID':value['DeviceID'],'Token':value['Token']}
    return _local_native,_local_model,files

def read_state(name,default=None):
    try:return plists.loads(private_read(name))
    except MissingFile:return default

_state_account=None
_state_baseline=None
_state_current=None

def clone_state(value):
    result=dict(value)
    for key in ('Base','TombstoneURLs'):
        if isinstance(result.get(key),dict):result[key]=dict(result[key])
    for key in ('Ignored','PendingRecords'):
        if isinstance(result.get(key),list):result[key]=list(result[key])
    return result

def history_state(account):
    global _state_account,_state_baseline,_state_current
    if _state_account==account and _state_current is not None:return _state_current
    value=read_state(STATE_FILE,{})
    if value and (not isinstance(value,dict) or value.get('Version')!=1 or value.get('Account')!=account):value={}
    if not value:value={'Version':1,'Account':account,'Base':{}}
    baseline=clone_state(value);journal=read_state(STATE_JOURNAL)
    if journal:
        if not isinstance(journal,dict) or journal.get('Version')!=1 or journal.get('Account')!=account:raise ValueError('Invalid History state journal')
        base=value.get('Base',{});sets=journal.get('BaseSet',{});removes=journal.get('BaseRemove',[]);values=journal.get('Values',{});removed=journal.get('RemoveKeys',[])
        if not isinstance(base,dict) or not isinstance(sets,dict) or not isinstance(removes,list) or not isinstance(values,dict) or not isinstance(removed,list):raise ValueError('Invalid History state journal')
        base=dict(base);base.update(sets)
        for url in removes:base.pop(url,None)
        value.update(values)
        for key in removed:value.pop(key,None)
        value['Base']=base
    _state_account=account;_state_baseline=baseline;_state_current=value
    return value

def write_history_state(value):
    global _state_baseline,_state_current
    if _state_baseline is None or _state_baseline.get('Account')!=value.get('Account'):
        private_write(STATE_FILE,plists.dumps(value,fmt=plists.FMT_BINARY));remove_state(STATE_JOURNAL);_state_baseline=clone_state(value);_state_current=value;return
    old_base=_state_baseline.get('Base',{});new_base=value.get('Base',{})
    sets={url:item for url,item in new_base.items() if old_base.get(url)!=item};removes=[url for url in old_base if url not in new_base]
    old_values={key:item for key,item in _state_baseline.items() if key!='Base'};new_values={key:item for key,item in value.items() if key!='Base'}
    values={key:item for key,item in new_values.items() if old_values.get(key)!=item};removed=[key for key in old_values if key not in new_values]
    if len(sets)+len(removes)>256 or 'TombstoneURLs' in values:
        private_write(STATE_FILE,plists.dumps(value,fmt=plists.FMT_BINARY));remove_state(STATE_JOURNAL);_state_baseline=clone_state(value)
    else:
        journal={'Version':1,'Account':value['Account'],'BaseSet':sets,'BaseRemove':removes,'Values':values,'RemoveKeys':removed}
        private_write(STATE_JOURNAL,plists.dumps(journal,fmt=plists.FMT_BINARY))
    _state_current=value

def remove_state(name):
    try:(STATE/name).unlink()
    except MissingFile:pass

def secure_tombstone(url,end,device):
    salt=os.urandom(64)
    return {'Attributes':TOMBSTONE_ATTRIBUTES,'StartTime':DISTANT_PAST,'EndTime':float(end),'UDID':device,'URLSalt':salt,'URLHash':hashlib.sha512(salt+url.encode('utf-8')).digest()}

def synchronize(account,guard):
    try:private_read(KEY_CACHE)
    except MissingFile:return None
    state=history_state(account);captured=snapshot(account,state)
    if captured is None:return {'state':'waiting-for-native-history'}
    native,local,event_files=captured;now=(datetime.datetime.utcnow()-datetime.datetime(2001,1,1)).total_seconds();cutoff=now-WINDOW
    pending=read_state('history-pending.plist');ack=read_state('history-ack.plist')
    if pending and ack and pending.get('Account')==account and ack.get('Account')==account and pending.get('Transaction')==ack.get('Transaction'):
        ignored=ack.get('Ignored',[])
        if not isinstance(ignored,list) or len(ignored)>10000 or any(not isinstance(url,text_type) or len(url)>131072 for url in ignored):raise ValueError('Invalid native History ignore list')
        known=set(state.get('Ignored',[]));known.update(ignored);state['Ignored']=sorted(known)
        if ack.get('Applied') is True:state['Base']={url:value for url,value in pending['Model'].items() if url not in known}
        elif ack.get('Reason')=='native-error':state['BlockedToken']=native['Token']
        for name in ('history-pending.plist','history-incoming.plist','history-ack.plist'):remove_state(name)
        write_history_state(state)
    if state.get('BlockedToken')==native['Token']:return {'state':'native-change-rejected'}
    state.pop('BlockedToken',None)
    if not guard():return None
    tombstone_urls=validated_tombstone_urls(state.get('TombstoneURLs'));base=state.get('Base',{})
    pending=state.get('PendingRecords',[])
    if not isinstance(pending,list) or len(pending)>10000 or any(not isinstance(name,text_type) or not name or len(name)>1024 for name in pending):pending=[]
    remote=Remote(client(),account,not bool(base),set(pending));pending=set(pending)-remote.acknowledged;ignored=set(state.get('Ignored',[]))
    if remote.unchanged:cloud={url:value for url,value in base.items() if value.get('Time',-1)>=cutoff and url not in ignored}
    else:
        cloud=remote.current(cutoff,tombstone_urls);state['TombstoneURLs']=tombstone_urls;cloud={url:value for url,value in cloud.items() if url not in ignored}
    uploads=[]
    for url,visit in local.items():
        if visit['Time']<cutoff:continue
        prior=base.get(url);existing=cloud.get(url)
        # A title edit does not resurrect a visit deleted in the cloud.
        if prior and existing is None and visit['Time']<=prior['Time']+TIME_TOLERANCE:continue
        if visit_changed(visit,prior) and visit_changed(visit,existing):
            uploads.append({'URL':visit['URL'],'Title':visit['Title'],'VisitTime':visit['Time'],'HTTPNonGet':visit['HTTPNonGet'],'LoadSuccessful':visit['LoadSuccessful']})
    deleted=[(url,value) for url,value in base.items() if value.get('Time',-1)>=cutoff and url not in local]
    for offset in range(0,len(uploads),50):pending.add(remote.save_batch('Visits',uploads[offset:offset+50],native['DeviceID'],guard))
    tombstones=[secure_tombstone(url,max(value['Time'],now),native['DeviceID']) for url,value in deleted]
    for offset in range(0,len(tombstones),50):pending.add(remote.save_batch('Tombstones',tombstones[offset:offset+50],native['DeviceID'],guard))
    state['PendingRecords']=sorted(pending)
    # Local changes win if both sides changed the same URL after the baseline.
    merged=dict(cloud)
    for url,value in deleted:merged.pop(url,None)
    for url,visit in local.items():
        prior=base.get(url);remote_visit=cloud.get(url)
        if remote_visit is None:
            if prior is None or visit['Time']>prior['Time']+TIME_TOLERANCE:merged[url]=visit
            else:merged.pop(url,None)
        elif visit_changed(visit,prior) and visit['Time']>=remote_visit['Time']-TIME_TOLERANCE:merged[url]=visit
    additions=[visit for url,visit in merged.items() if visit_changed(visit,local.get(url))]
    removals=[url for url,visit in local.items() if visit['Time']>=cutoff and url not in merged and url in base]
    next_base={url:visit for url,visit in merged.items() if visit['Time']>=cutoff}
    if additions or removals:
        transaction=text_type(uuid.uuid4()).upper();plan={'Version':1,'Account':account,'Transaction':transaction,'Expected':native['Token'],'Add':additions,'Remove':removals}
        pending={'Version':1,'Account':account,'Transaction':transaction,'Model':next_base}
        write_history_state(state);private_write('history-pending.plist',plists.dumps(pending,fmt=plists.FMT_BINARY));private_write('history-incoming.plist',plists.dumps(plan,fmt=plists.FMT_BINARY));post('org.aquatransport.history.updated.%d'%os.getuid())
        state_name='applying-native-changes'
    else:
        state['Base']=next_base;write_history_state(state);state_name='ok'
    for path in event_files:
        try:path.unlink()
        except MissingFile:pass
    return {'state':state_name,'local':len(local),'cloud':len(cloud),'uploaded':len(uploads),'tombstones':len(tombstones),'incoming':len(additions),'removed':len(removals)}
