from __future__ import absolute_import
from __future__ import print_function
from __future__ import division

"""
enip.logix_write_test	-- Write Tag Fragmented within the elements of an atomic array

A Write Tag Fragmented carries the bytes at a byte offset into the elements written, and a
client may cut a large write anywhere (pycomm3 cuts it at its connection size), so a fragment
may begin and end within an element.
"""

import logging
import struct

import pytest

from . import client, device, parser
from .device_test import simulator

log				= logging.getLogger( "write.test" )


def fragment( tag, tag_type, elements, offset, raw ):
    """A Write Tag Fragmented request of the raw bytes at offset, of a write of elements in all."""
    return ( parser.USINT.produce( 0x53 ) + parser.EPATH.produce( {'segment': device.parse_path( tag )} )
             + parser.UINT.produce( tag_type ) + parser.UINT.produce( elements )
             + parser.UDINT.produce( offset ) + raw )


def send( conn, request ):
    """Send the request, returning the reply's status and any extended status."""
    conn.unconnected_send( request=request )
    rpy,_			= client.await_response( conn, timeout=5.0 )
    reply			= rpy.enip.CIP.send_data.CPF.item[1].unconnected_send.request
    return reply.status, reply.get( 'status_ext.data' ) or None


def read( conn, tag ):
    for _,_,_,_,sts,val in conn.pipeline( operations=client.parse_operations( [ tag ] ), timeout=5.0 ):
        assert sts in ( 0, 6 ), "Read %s failed: %r" % ( tag, sts )
        return val


@pytest.mark.parametrize( "kind,code,fmt,values", [
    ( "INT",	0xC3, '<h', [ i * 37 - 900 for i in range( 50 ) ] ),
    ( "DINT",	0xC4, '<i', [ i * 123457 - 3000000 for i in range( 50 ) ] ),
    ( "LINT",	0xC5, '<q', [ i * 12345678901 - 300000000000 for i in range( 50 ) ] ),
    ( "REAL",	0xCA, '<f', [ i * 1.5 - 30 for i in range( 50 ) ] ),
] )
def test_write_fragments_within_elements( kind, code, fmt, values ):
    """A write cut into 23-byte fragments (never whole elements, so each begins and ends within an
    element) writes every element."""
    raw				= b''.join( struct.pack( fmt, v ) for v in values )
    with simulator( "Big=%s[%d]" % ( kind, len( values ))) as address:
        with client.connector( *address, timeout=5.0 ) as conn:
            for off in range( 0, len( raw ), 23 ):
                assert send( conn, fragment( "Big", code, len( values ), off, raw[off:off+23] )) == ( 0x00, None )
            assert read( conn, "Big[0-%d]" % ( len( values ) - 1 )) == values


def test_write_fragment_of_whole_elements_beginning_within_one():
    """A fragment 2 elements long, beginning 2 bytes into element 0, changes the upper half of
    element 0, all of element 1, and the lower half of element 2."""
    with simulator( "Four=DINT[4]" ) as address:
        with client.connector( *address, timeout=5.0 ) as conn:
            assert send( conn, fragment( "Four", 0xC4, 4, 2, b'\x11' * 8 )) == ( 0x00, None )
            assert read( conn, "Four[0-3]" ) == [
                struct.unpack( '<i', b'\x00\x00\x11\x11' )[0], 0x11111111,
                struct.unpack( '<i', b'\x11\x11\x00\x00' )[0], 0 ]


def test_write_fragment_failures_change_nothing():
    """A fragment beyond the elements written is too much data (0x15); elements beyond the end of
    the tag are refused (0xFF/0x2105)."""
    with simulator( "Four=DINT[4]" ) as address:
        with client.connector( *address, timeout=5.0 ) as conn:
            assert send( conn, fragment( "Four", 0xC4, 2, 6, b'\x22' * 3 )) == ( 0x15, None )
            assert send( conn, fragment( "Four[2]", 0xC4, 4, 0, b'\x22' * 16 )) == ( 0xFF, [ 0x2105 ] )
            assert send( conn, fragment( "Four[2]", 0xC4, 4, 5, b'\x22' * 3 )) == ( 0xFF, [ 0x2105 ] )
            assert read( conn, "Four[0-3]" ) == [ 0, 0, 0, 0 ]
