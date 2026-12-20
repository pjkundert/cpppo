from __future__ import absolute_import
from __future__ import print_function
from __future__ import division

"""
enip.client_reply_test	-- Pairing each reply with its request

A device may answer the requests in flight on one session out of order (#78), and a reply may
arrive after its request timed out (#32).  A relay between cpppo's client and its simulator
reorders, delays or withholds the replies.
"""

import contextlib
import logging
import socket
import struct
import threading

import pytest

from . import client
from .device_test import simulator
from .get_attribute import proxy

log				= logging.getLogger( "reply.test" )

NAMES				= [ "A", "B", "C", "D" ]
VALUES				= [ 11, 22, 33, 44 ]
TAGS				= [ "%s=INT" % name for name in NAMES ]
REPLIES				= ( 0x6F, 0x70 )	# Send RR Data, Send Unit Data


class relay( object ):
    """A TCP relay to a simulator, for any number of connections in turn.  Requests pass straight
    through.  Each Send RR Data or Send Unit Data reply goes to .policy( frame, send ), which may
    send it at once, later or never; with no .policy, it is sent at once.  Other replies (eg.
    Register Session, List Identity) are always sent at once."""
    def __init__( self, target ):
        self.target		= target
        self.policy		= None
        self.sockets		= []
        self.listener		= socket.socket( socket.AF_INET, socket.SOCK_STREAM )
        self.listener.bind( ( '127.0.0.1', 0 ))
        self.listener.listen( 5 )
        self.address		= self.listener.getsockname()
        self.start( self.accept )

    @staticmethod
    def start( target, *args ):
        thread			= threading.Thread( target=target, args=args )
        thread.daemon		= True
        thread.start()

    def accept( self ):
        while True:
            try:
                near,_		= self.listener.accept()
            except Exception:
                return
            far			= socket.create_connection( self.target )
            self.sockets.extend( [ near, far ] )
            lock		= threading.Lock()
            def send( frame, near=near, lock=lock ):
                with lock:
                    near.sendall( frame )
            self.start( self.requests, near, far )
            self.start( self.replies, far, near, send )

    @staticmethod
    def requests( near, far ):
        try:
            while True:
                data		= near.recv( 65536 )
                if not data:
                    break
                far.sendall( data )
        except Exception:
            pass
        far.close()

    def replies( self, far, near, send ):
        buf			= b''
        try:
            while True:
                data		= far.recv( 65536 )
                if not data:
                    break
                buf	       += data
                while len( buf ) >= 24:
                    size	= 24 + struct.unpack( '<H', buf[2:4] )[0]
                    if len( buf ) < size:
                        break
                    frame,buf	= buf[:size],buf[size:]
                    command	= struct.unpack( '<H', frame[:2] )[0]
                    if self.policy and command in REPLIES:
                        self.policy( frame, send )
                    else:
                        send( frame )
        except Exception:
            pass
        near.close()

    def close( self ):
        for sock in [ self.listener ] + self.sockets:
            try:
                sock.close()
            except Exception:
                pass


def swapped():
    """A policy holding each reply 'til the next arrives, then sending that one first: replies 1, 0,
    3, 2, ..."""
    held			= []
    def policy( frame, send ):
        if held:
            send( frame )
            send( held.pop() )
        else:
            held.append( frame )
    return policy


def anonymous( frame, send ):
    """A policy blanking each reply's sender context, and a Class 3 connected reply's sequence count,
    as a counterparty that doesn't return them might."""
    frame			= frame[:12] + b'\x00' * 8 + frame[20:]	# Encapsulation sender context
    if struct.unpack( '<H', frame[:2] )[0] == 0x70:			# Send Unit Data
        frame			= frame[:44] + b'\x00\x00' + frame[46:]	# Connected data item sequence count
    send( frame )


def delayed():
    """A policy holding the first reply 'til the next arrives, then sending it just before that one;
    the rest are sent at once.  The first request times out, and its reply arrives late."""
    held			= []
    def policy( frame, send ):
        if held is not None and not held:
            held.append( frame )
            return
        if held:
            send( held.pop() )
        send( frame )
    return policy


def withheld( frame, send ):
    """A policy sending no reply."""
    pass


@contextlib.contextmanager
def relayed( *tags ):
    """A simulator serving the tags, behind a relay; yields the relay."""
    with simulator( *tags ) as address:
        via			= relay( address )
        try:
            yield via
        finally:
            via.close()


def assign( conn ):
    """Write each of the VALUES to its tag."""
    operations			= client.parse_operations(
        [ "%s=%d" % ( name, value ) for name,value in zip( NAMES, VALUES ) ] )
    failures,_			= conn.process( operations=operations, timeout=5.0 )
    assert not failures


def values( harvested ):
    return [ val for _,_,_,_,_,val in harvested ]


def test_replies_out_of_order_are_paired_with_their_requests():
    """#78: a device answering the requests in flight out of order."""
    with relayed( *TAGS ) as via:
        with client.connector( *via.address, timeout=5.0 ) as conn:
            assign( conn )
            via.policy		= swapped()
            got			= values( conn.pipeline(
                operations=client.parse_operations( NAMES ), depth=2, timeout=5.0 ))
    assert got == [ [ v ] for v in VALUES ]


def test_late_reply_is_not_paired_with_a_later_request():
    """#32: a reply arriving after its request timed out, just before the next request's reply.  The
    timeout raises NoReplyError; the session stays usable, and drops the late reply."""
    with relayed( *TAGS ) as via:
        with client.connector( *via.address, timeout=5.0 ) as conn:
            assign( conn )
            via.policy		= delayed()
            with pytest.raises( client.NoReplyError ):
                list( conn.synchronous( operations=client.parse_operations( [ "A" ] ), timeout=0.5 ))
            got			= values( conn.synchronous(
                operations=client.parse_operations( [ "B" ] ), timeout=5.0 ))
    assert got == [ [ 22 ] ]


def test_multiple_service_packets_out_of_order():
    """Two Multiple Service Packets in flight, of two reads each, answered out of order."""
    with relayed( *TAGS ) as via:
        with client.connector( *via.address, timeout=5.0 ) as conn:
            assign( conn )
            via.policy		= swapped()
            harvested		= list( conn.pipeline(
                operations=client.parse_operations( NAMES ), depth=1, multiple=120, timeout=5.0 ))
    assert [ idx for idx,_,_,_,_,_ in harvested ] == [ 0, 0, 1, 1 ]
    assert values( harvested ) == [ [ v ] for v in VALUES ]


def test_connected_replies_out_of_order():
    """Class 3 connected replies carry no sender context; they're paired by sequence count."""
    with relayed( *TAGS ) as via:
        connection		= client.explicit( *via.address, timeout=5.0, connection_path=None )
        with connection:
            assign( connection )
            via.policy		= swapped()
            got			= values( connection.pipeline(
                operations=client.parse_operations( NAMES ), depth=2, timeout=5.0 ))
    assert got == [ [ v ] for v in VALUES ]


def test_unconnected_replies_without_sender_context_are_paired_in_order():
    """A counterparty that doesn't return the sender context has its replies paired in order."""
    with relayed( *TAGS ) as via:
        with client.connector( *via.address, timeout=5.0 ) as conn:
            assign( conn )
            via.policy		= anonymous
            got			= values( conn.pipeline(
                operations=client.parse_operations( NAMES ), depth=2, timeout=5.0 ))
            assert conn.in_order
    assert got == [ [ v ] for v in VALUES ]


def test_connected_replies_without_sequence_count_are_paired_in_order():
    """A Class 3 counterparty that doesn't return the sequence count has its replies paired in
    order."""
    with relayed( *TAGS ) as via:
        connection		= client.explicit( *via.address, timeout=5.0, connection_path=None )
        with connection:
            assign( connection )
            via.policy		= anonymous
            got			= values( connection.pipeline(
                operations=client.parse_operations( NAMES ), depth=2, timeout=5.0 ))
            assert connection.in_order
    assert got == [ [ v ] for v in VALUES ]


def test_proxy_read_closes_its_gateway_on_failure():
    """An exception raised while iterating proxy.read closes the gateway; the next read opens
    another."""
    with relayed( *TAGS ) as via:
        gateway			= proxy( *via.address, timeout=0.5 )
        assert list( gateway.read( [ "A" ] )) == [ [ 0 ] ]
        assert gateway.gateway is not None
        via.policy		= withheld
        with pytest.raises( client.NoReplyError ):
            list( gateway.read( [ "A" ] ))
        assert gateway.gateway is None
        via.policy		= None
        assert list( gateway.read( [ "A" ] )) == [ [ 0 ] ]
        gateway.close_gateway()


def test_proxy_read_stopped_early_keeps_its_gateway():
    """Stopping early leaves the gateway open.  The reply to a request still in flight is dropped
    when it arrives, so the next read gets its own replies."""
    with relayed( *TAGS ) as via:
        gateway			= proxy( *via.address, timeout=5.0 )
        with client.connector( *via.address, timeout=5.0 ) as conn:
            assign( conn )
        reader			= gateway.read( [ "A", "B" ] )
        assert next( reader ) == [ 11 ]
        reader.close()
        assert gateway.gateway is not None
        assert list( gateway.read( [ "C", "D" ] )) == [ [ 33 ], [ 44 ] ]
        gateway.close_gateway()
