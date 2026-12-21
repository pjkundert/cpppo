from __future__ import absolute_import
from __future__ import print_function
from __future__ import division

"""Set Attributes All (service 0x02), and Set Attribute Single, of attributes of any type.

The data of Set Attributes All holds, in order, the value of each of the Object's attributes that Get
Attributes All returns, except those marked Attribute.MASK_SA_ALL (not settable).  Every value is
parsed with its Attribute's own parser (so SSTRING and STRING work) before any is assigned.

Besides cpppo's own client, pylogix and pycomm3 send Set Attributes All, each building the request
itself with its generic CIP messaging; they are skipped where not installed (pycomm3 needs Python 3).

"""

import contextlib

import pytest

from . import client, device, parser
from .device_test import simulator

has_pylogix			= False
try:
    import pylogix
    has_pylogix			= True
except Exception:
    pass

has_pycomm3			= False
try:
    import pycomm3
    has_pycomm3			= True
except Exception:
    pass


class Widget( device.Object ):
    """A vendor specific Object with attributes of mixed types, one that is hidden from Get Attributes
    All and one that is not settable by Set Attributes All."""
    class_id			= 0x372

    def __init__( self, name=None, **kwds ):
        super( Widget, self ).__init__( name=name, **kwds )
        self.attribute['1']	= device.Attribute( 'Count',	parser.INT,	default=7 )
        self.attribute['2']	= device.Attribute( 'Label',	parser.SSTRING,	default="Widget" )
        self.attribute['3']	= device.Attribute( 'Levels',	parser.DINT,	default=[ 1, -2, 3 ] )
        self.attribute['4']	= device.Attribute( 'Gain',	parser.REAL,	default=1.5 )
        self.attribute['5']	= device.Attribute( 'Serial',	parser.UDINT,	default=12345,
                                                    mask=device.Attribute.MASK_SA_ALL )
        self.attribute['6']	= device.Attribute( 'Notes',	parser.STRING,	default="odd" )
        self.attribute['7']	= device.Attribute( 'Secret',	parser.USINT,	default=99,
                                                    mask=device.Attribute.MASK_GA_ALL )


class Fixed( device.Object ):
    """An Object with no attributes settable by Set Attributes All."""
    class_id			= 0x373

    def __init__( self, name=None, **kwds ):
        super( Fixed, self ).__init__( name=name, **kwds )
        self.attribute['1']	= device.Attribute( 'Serial',	parser.UDINT,	default=5,
                                                    mask=device.Attribute.MASK_SA_ALL )


def widget_data( count, label, levels, gain, notes ):
    """The Set Attributes All data for a Widget: its settable attributes (not Serial or Secret)."""
    return list( bytearray(
        parser.INT.produce( count ) + parser.SSTRING.produce( label )
        + b''.join( parser.DINT.produce( v ) for v in levels )
        + parser.REAL.produce( gain ) + parser.STRING.produce( notes )))


def widget_all( count, label, levels, gain, serial, notes ):
    """What Get Attributes All returns for a Widget: all but Secret."""
    return list( bytearray(
        parser.INT.produce( count ) + parser.SSTRING.produce( label )
        + b''.join( parser.DINT.produce( v ) for v in levels )
        + parser.REAL.produce( gain ) + parser.UDINT.produce( serial ) + parser.STRING.produce( notes )))


def identity_data( name, state=0xff ):
    """Identity's attributes 1-10, as Get Attributes All returns them."""
    return list( bytearray(
        parser.INT.produce( 1 ) + parser.INT.produce( 0x0e ) + parser.INT.produce( 0x36 )
        + parser.INT.produce( 0x0b14 ) + parser.WORD.produce( 0x3160 ) + parser.UDINT.produce( 0x6c061a )
        + parser.SSTRING.produce( name ) + parser.USINT.produce( state )
        + parser.UINT.produce( 0 ) + parser.USINT.produce( 0 )))


@contextlib.contextmanager
def connection( address, connected ):
    """Unconnected (client.connector, with Unconnected Send) or connected (client.explicit, Forward
    Open'd with no connection path, to the Message Router) explicit messaging."""
    if connected:
        conn			= client.explicit( *address, timeout=5.0, connection_path=None )
    else:
        conn			= client.connector( *address, timeout=5.0 )
    with conn:
        yield conn


def run( conn, method, path, data=None ):
    """Perform one operation; return its (status, value)."""
    op				= dict( method=method, path=path )
    if data is not None:
        op.update( data=data, elements=None )
    results			= list( conn.pipeline( operations=[ op ] ))
    assert len( results ) == 1
    _,_,_,_,sts,val		= results[0]
    return sts,val


@pytest.fixture( params=[ False, True ], ids=[ "unconnected", "connected" ] )
def connected( request ):
    return request.param


def test_round_trip_custom_object( connected ):
    with simulator() as address:
        widget			= Widget( instance_id=1 )
        Fixed( instance_id=1 )
        with connection( address, connected ) as conn:
            sts,before		= run( conn, 'get_attributes_all', '@0x372/1' )
            assert sts == 0 and before == widget_all( 7, "Widget", [ 1, -2, 3 ], 1.5, 12345, "odd" )

            new			= widget_data( -300, "Renamed longer", [ 10, 20, -30 ], 2.25, "an odd length string" )
            assert run( conn, 'set_attributes_all', '@0x372/1', new ) == ( 0, True )
            assert widget.attribute['1'].value == -300
            assert widget.attribute['2'].value == "Renamed longer"
            assert list( widget.attribute['3'].value ) == [ 10, 20, -30 ]
            assert widget.attribute['4'].value == 2.25
            assert widget.attribute['6'].value == "an odd length string"
            assert widget.attribute['5'].value == 12345	# Not settable
            assert widget.attribute['7'].value == 99	# Hidden

            sts,after		= run( conn, 'get_attributes_all', '@0x372/1' )
            assert sts == 0 and after == widget_all( -300, "Renamed longer", [ 10, 20, -30 ], 2.25, 12345,
                                                     "an odd length string" )

            # Empty strings round trip, too
            assert run( conn, 'set_attributes_all', '@0x372/1', widget_data( 0, "", [ 0, 0, 0 ], 0.0, "" )) == ( 0, True )
            assert widget.attribute['2'].value == "" and widget.attribute['6'].value == ""

            # Called directly, without elements, it takes all of the octets supplied
            req			= conn.set_attributes_all( '@0x372/1', new, send=False )
            assert req.set_attributes_all.elements == len( new )


def test_round_trip_identity( connected ):
    """Identity's Product Name is an SSTRING, in the middle of its attributes."""
    with simulator() as address:
        with connection( address, connected ) as conn:
            sts,before		= run( conn, 'get_attributes_all', '@1/1' )
            assert sts == 0 and before == identity_data( "1756-L61/B LOGIX5561" )
            assert run( conn, 'set_attributes_all', '@1/1', identity_data( "Renamed", state=3 )) == ( 0, True )
            assert device.lookup( 1, 1 ).attribute['7'].value == "Renamed"
            sts,after		= run( conn, 'get_attributes_all', '@1/1' )
            assert sts == 0 and after == identity_data( "Renamed", state=3 )


def test_set_attribute_single_strings( connected ):
    with simulator() as address:
        widget			= Widget( instance_id=1 )
        with connection( address, connected ) as conn:
            for attr,value,produce in ( ( 2, "Single", parser.SSTRING ), ( 6, "Single again", parser.STRING )):
                assert run( conn, 'set_attribute_single', '@0x372/1/%d' % attr,
                            list( bytearray( produce.produce( value )))) == ( 0, True )
                assert widget.attribute[str(attr)].value == value
                sts,val		= run( conn, 'get_attribute_single', '@0x372/1/%d' % attr )
                assert sts == 0 and val == list( bytearray( produce.produce( value )))
            assert run( conn, 'set_attribute_single', '@1/1/7',
                        list( bytearray( parser.SSTRING.produce( "Ident" )))) == ( 0, True )
            assert device.lookup( 1, 1 ).attribute['7'].value == "Ident"

            # An array attribute takes all its elements, and the wrong amount of data is an error
            assert run( conn, 'set_attribute_single', '@0x372/1/3',
                        list( bytearray( b''.join( parser.DINT.produce( v ) for v in ( 4, 5, 6 ))))) == ( 0, True )
            assert list( widget.attribute['3'].value ) == [ 4, 5, 6 ]
            for data,status in ( ( [ 0 ] * 11, 0x13 ), ( [ 0 ] * 13, 0x15 )):
                assert run( conn, 'set_attribute_single', '@0x372/1/3', data ) == ( status, None )
            assert list( widget.attribute['3'].value ) == [ 4, 5, 6 ]
            assert run( conn, 'set_attribute_single', '@0x372/1/2',
                        list( bytearray( parser.SSTRING.produce( "Short" )))[:-1] ) == ( 0x13, None )
            assert widget.attribute['2'].value == "Single"


def test_set_attributes_all_failures( connected ):
    with simulator() as address:
        widget			= Widget( instance_id=1 )
        fixed			= Fixed( instance_id=1 )
        good			= widget_data( 1, "Good", [ 1, 2, 3 ], 3.5, "ok" )
        with connection( address, connected ) as conn:
            def snapshot():
                return run( conn, 'get_attributes_all', '@0x372/1' )

            _,before		= snapshot()
            # Too little data: every length short of the whole is rejected, as is the data cut
            # in the middle of the string, and nothing is changed, even the earlier attributes
            for cut in ( 1, 2, 3, 4, 10, len( good ) - 1 ):
                assert run( conn, 'set_attributes_all', '@0x372/1', good[:cut] ) == ( 0x13, None ), cut
                assert snapshot() == ( 0, before ), cut
            # Too much
            for extra in ( [ 0 ], [ 0 ] * 20 ):
                assert run( conn, 'set_attributes_all', '@0x372/1', good + extra ) == ( 0x15, None )
                assert snapshot() == ( 0, before )
            # But exactly enough is fine
            assert run( conn, 'set_attributes_all', '@0x372/1', good ) == ( 0, True )
            assert snapshot() != ( 0, before )

            # No attributes settable
            assert run( conn, 'set_attributes_all', '@0x373/1', [ 1, 2, 3, 4 ] ) == ( 0x0E, None )
            assert fixed.attribute['1'].value == 5


def widget_values( widget ):
    """The Widget's settable attribute values, as widget_data takes them."""
    return ( widget.attribute['1'].value, widget.attribute['2'].value, list( widget.attribute['3'].value ),
             widget.attribute['4'].value, widget.attribute['6'].value )


@pytest.mark.skipif( not has_pylogix, reason="Needs pylogix" )
def test_pylogix_sends_set_attributes_all():
    """pylogix's generic Message (unconnected) sends Set Attributes All to a vendor specific class,
    which needs a 16-bit class segment.  cpppo sets the Widget, and refuses data one octet short with
    0x13 (Not enough data), changing nothing."""
    values			= ( -300, "From pylogix", [ 10, 20, -30 ], 2.25, "an odd length string" )
    with simulator() as address:
        widget			= Widget( instance_id=1 )
        with pylogix.PLC( address[0] ) as plc:
            plc.Port		= address[1]
            data		= bytes( bytearray( widget_data( *values )))
            rsp			= plc.Message( 0x02, 0x372, 1, data=data )
            assert rsp.Status == "Success", rsp.Status
            assert widget_values( widget ) == values

            rsp			= plc.Message( 0x02, 0x372, 1, data=bytes( bytearray( widget_data(
                1, "Cut short", [ 0, 0, 0 ], 0.0, "lost" )))[:-1] )
            assert rsp.Status == "Not enough data", rsp.Status
            assert widget_values( widget ) == values


@pytest.mark.skipif( not has_pycomm3, reason="Needs pycomm3" )
@pytest.mark.parametrize( "framing", [
    dict( connected=False, route_path=False ),		# Unconnected, to the device addressed
    dict( connected=False, unconnected_send=True ),	# In an Unconnected Send, w/ an empty route path
    dict( connected=True ),
], ids=[ "unconnected", "unconnected_send", "connected" ] )
def test_pycomm3_sends_set_attributes_all( framing ):
    """pycomm3's generic_message sends Set Attributes All, unconnected (directly, or in an
    Unconnected Send) or connected.  cpppo sets the Widget, and refuses data one octet short with
    0x13, changing nothing.  (Unconnected and not in an Unconnected Send, pycomm3 appends its route
    path to the request unless route_path=False; to a device, that is more data: 0x15.)"""
    values			= ( 1234, "From pycomm3", [ -1, 0, 1 ], -0.5, "even" )
    with simulator() as address:
        widget			= Widget( instance_id=1 )
        with pycomm3.CIPDriver( '%s:%d' % address ) as driver:
            def send( data ):
                return driver.generic_message(
                    service=pycomm3.Services.set_attributes_all, class_code=0x372, instance=1,
                    request_data=data, name='set_attributes_all', **framing )
            rsp			= send( bytes( bytearray( widget_data( *values ))))
            assert rsp, rsp
            assert widget_values( widget ) == values

            rsp			= send( bytes( bytearray( widget_data( 1, "Cut short", [ 0, 0, 0 ], 0.0, "lost" )))[:-1] )
            assert not rsp and rsp.error == "Insufficient command data", rsp
            assert widget_values( widget ) == values
