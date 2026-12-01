"""Bridge native Darwin notifications; no periodic scheduling."""
from __future__ import absolute_import, division, print_function, unicode_literals
import ctypes
import os
import select

_LIBRARY=ctypes.CDLL('/usr/lib/libSystem.B.dylib')


def post(name):
    if _LIBRARY.notify_post(name.encode('utf-8')):
        raise RuntimeError('Could not post Safari change notification')


class Channel(object):
    def __init__(self,name):
        descriptor=ctypes.c_int(-1)
        self.token=ctypes.c_int()
        if _LIBRARY.notify_register_file_descriptor(name.encode('utf-8'),ctypes.byref(descriptor),0,ctypes.byref(self.token)):
            raise RuntimeError('Could not register Safari change notification')
        self.fd=descriptor.value

    def drain(self):
        if len(os.read(self.fd,4))!=4:
            raise RuntimeError('Safari notification channel closed')
        # Coalesce notifications that arrived while a sync was in progress.
        while select.select([self.fd],[],[],0)[0]:
            if len(os.read(self.fd,4))!=4:
                raise RuntimeError('Safari notification channel closed')

    def wait(self):
        select.select([self.fd],[],[])
        self.drain()

    def close(self):
        if self.fd is not None:
            _LIBRARY.notify_cancel(self.token)
            try:os.close(self.fd)
            except OSError:pass
            self.fd=None


class Channels(object):
    def __init__(self,names):
        self.channels={key:Channel(name) for key,name in names.items()}

    def wait(self):
        by_fd={channel.fd:(key,channel) for key,channel in self.channels.items()}
        ready=select.select(list(by_fd),[],[])[0]
        result=set()
        while ready:
            for descriptor in ready:
                key,channel=by_fd[descriptor]
                channel.drain();result.add(key)
            ready=select.select(list(by_fd),[],[],0)[0]
        return result

    def close(self):
        for channel in self.channels.values():channel.close()
