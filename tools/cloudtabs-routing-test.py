from __future__ import print_function,unicode_literals
import os,shutil,sys,tempfile
sys.path.insert(0,os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),'build','cloudtabs-system'))
import client,plists,sync
from compat import Path

directory=tempfile.mkdtemp(prefix='aq-cloudtabs-routing-')
saved=(client.STATE,sync.current_account,sync.local_snapshot,sync.bookmarks.synchronize,sync.history.synchronize)
calls=[]
try:
    client.STATE=Path(directory)
    client.private_write('session.plist',plists.dumps({'dsid':'fixture','tokens':{}},fmt=plists.FMT_BINARY))
    sync.current_account=lambda require_safari=True:'fixture'
    sync.local_snapshot=lambda account:(_ for _ in ()).throw(AssertionError('tab path ran'))
    sync.bookmarks.synchronize=lambda account,guard:(_ for _ in ()).throw(AssertionError('bookmark path ran'))
    sync.history.synchronize=lambda account,guard:calls.append(account) or {'state':'ok'}
    marker=object()
    assert sync.synchronize(marker,features=set(['history'])) is marker
    assert calls==['fixture']
finally:
    client.STATE,sync.current_account,sync.local_snapshot,sync.bookmarks.synchronize,sync.history.synchronize=saved
    shutil.rmtree(directory)
print('PASS: a History notification runs only History and leaves tabs and bookmarks asleep')
