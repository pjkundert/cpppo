from __future__ import absolute_import
from __future__ import print_function
from __future__ import division

import logging
import struct

import pytest

from ...dotdict import dotdict
from . import client, parser
from .device_test import simulator

has_pylogix			= False
try:
    import pylogix
    has_pylogix			= True
except Exception:
    pass

log				= logging.getLogger( "lgx.test" )


def test_logix_string_record():
    record			= parser.LOGIX_STRING.record( 'R-17' )
    raw				= parser.octets_encode( record.data.input )
    assert len( raw ) == 88
    assert raw[:8] == struct.pack( '<i', 4 ) + b'R-17'
    assert raw[8:] == b'\x00' * 80
    assert parser.LOGIX_STRING.decode( record ) == 'R-17'
    assert parser.LOGIX_STRING.decode( parser.LOGIX_STRING.record()) == ''
    assert parser.LOGIX_STRING.decode( parser.LOGIX_STRING.record( b'caf\xe9' )) == u'caf\xe9'
    with pytest.raises( AssertionError ):
        parser.LOGIX_STRING.record( 'x' * 83 )


def read( conn, *tags ):
    """Each tag's Read Tag reply: (type, structure_tag, raw data)."""
    results			= []
    for _,_,_,rpy,sts,val in conn.pipeline( operations=client.parse_operations( tags )):
        assert sts in (0, None), "Read failed with status %r" % ( sts, )
        reply			= rpy.read_frag if 'read_frag' in rpy else rpy.read_tag
        results.append( ( reply.type, reply.get( 'structure_tag' ), parser.octets_encode( val.input )))
    return results


def write( conn, tag, raw, elements=1, handle=parser.LOGIX_STRING.structure_tag, offset=None ):
    """Write Tag (0x4D) of raw STRUCT data by cpppo's client, in the order a Logix client sends it:
    type 0x02A0, the structure handle, the element count, then the data; or a Write Tag Fragmented
    (0x53) of the data at a byte offset.  Returns the reply status."""
    conn.write( tag, data=raw, elements=elements, offset=offset, tag_type=parser.STRUCT.tag_type,
                structure_tag=handle, timeout=5.0 )
    rpy,_			= client.await_response( conn, timeout=5.0 )
    return rpy.enip.CIP.send_data.CPF.item[1].unconnected_send.request.status


def strings( *values ):
    return b''.join( parser.octets_encode( parser.LOGIX_STRING.record( v ).data.input ) for v in values )


def test_logix_string_served_as_structure():
    """A tag declared LOGIX_STRING answers a read with the Logix STRING structure: type 0x02A0, handle
    0x0FCE, 88 bytes per element.  A write replaces whole elements; a CIP STRING tag is unchanged."""
    with simulator( "Recipe=LOGIX_STRING", "Names=LOGIX_STRING[3]", "Note=STRING" ) as address:
        with client.connector( *address, timeout=5.0 ) as conn:
            ((typ, handle, raw),)	= read( conn, "Recipe" )
            assert ( typ, handle, raw ) == ( 0x02A0, 0x0FCE, b'\x00' * 88 )

            assert write( conn, "Recipe", strings( "R-17" )) == 0x00
            assert write( conn, "Names[1]", strings( "B", "C" ), elements=2 ) == 0x00
            ((_,_,raw),)	= read( conn, "Recipe" )
            assert parser.LOGIX_STRING.decode( dotdict( data=dotdict( input=raw ))) == 'R-17'
            ((_,_,raw),)	= read( conn, "Names[0-2]" )
            assert [ parser.LOGIX_STRING.decode( dotdict( data=dotdict( input=raw[i:i+88] )))
                     for i in range( 0, len( raw ), 88 ) ] == [ '', 'B', 'C' ]

            # A write of part of an element (Not enough data), or with another structure's handle,
            # changes nothing
            assert write( conn, "Recipe", strings( "X" )[:40] ) == 0x13
            assert write( conn, "Recipe", strings( "X" ), handle=0x1234 ) == 0xFF
            ((_,_,raw),)	= read( conn, "Recipe" )
            assert parser.LOGIX_STRING.decode( dotdict( data=dotdict( input=raw ))) == 'R-17'

            for _,_,_,rpy,sts,val in conn.pipeline( operations=client.parse_operations( [ "Note" ] )):
                assert rpy.read_tag.type == parser.STRING.tag_type


def test_logix_string_written_in_fragments():
    """A Write Tag Fragmented may begin and end anywhere within the elements, as pycomm3 splits a
    large write at its connection size: three Logix STRINGs sent in 100-byte pieces write all three.
    A piece beyond the elements written (Too much data) changes nothing."""
    with simulator( "Names=LOGIX_STRING[3]" ) as address:
        with client.connector( *address, timeout=5.0 ) as conn:
            raw			= strings( "Alpha", "Beta", "Gamma" )
            for off in range( 0, len( raw ), 100 ):
                assert write( conn, "Names", raw[off:off+100], elements=3, offset=off ) == 0x00
            assert write( conn, "Names", raw[:100], elements=3, offset=200 ) == 0x15
            ((_,_,got),)	= read( conn, "Names[0-2]" )
            assert [ parser.LOGIX_STRING.decode( dotdict( data=dotdict( input=got[i:i+88] )))
                     for i in range( 0, len( got ), 88 ) ] == [ 'Alpha', 'Beta', 'Gamma' ]


@pytest.mark.skipif( not has_pylogix, reason="Needs pylogix" )
def test_pylogix_logix_string():
    """pylogix reads and writes a Logix STRING tag as text, alone and in a batch read."""
    with simulator( "Recipe=LOGIX_STRING", "Line.Station[0].Recipe=LOGIX_STRING",
                    "Line.Station[1].Recipe=LOGIX_STRING", "Count=DINT" ) as address:
        with pylogix.PLC( address[0] ) as plc:
            plc.Port		= address[1]
            assert plc.Read( "Recipe" ).Value == ''
            assert plc.Write( "Recipe", "R-17" ).Status == "Success"
            assert plc.Write( "Line.Station[1].Recipe", "Blend 4" ).Status == "Success"
            assert plc.Read( "Recipe" ).Value == 'R-17'
            batch		= plc.Read( [ "Recipe", "Line.Station[1].Recipe", "Count" ] )
            assert [ ( r.TagName, r.Value, r.Status ) for r in batch ] == [
                ( "Recipe", 'R-17', "Success" ),
                ( "Line.Station[1].Recipe", 'Blend 4', "Success" ),
                ( "Count", 0, "Success" ) ]
