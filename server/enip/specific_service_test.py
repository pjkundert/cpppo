from __future__ import absolute_import
from __future__ import print_function
from __future__ import division

"""Object class specific services: one service code, with a grammar for each class.

Service code 0x4C is Read Tag to a Logix tag, Read Template to the Template Object, and here, Read
Reading to a Gauge.  Each request is parsed with the grammar of the class of the Object its path
routes to, wherever it is parsed: an Unconnected Send, a connected request, or a request within a
Multiple Service Packet.

"""

import pytest

from . import client, device, logix, parser, taglist
from .device_test import simulator
from .taglist_test import declared, parsed


class Gauge( device.Object ):
    """A test Object class with its own meaning for service code 0x4C: Read Reading, whose request
    data is a USINT channel number (where Read Tag has a UINT element count).  It answers like a
    Read Tag of one DINT, which cpppo's client can parse."""
    class_id			= 0x370		# A vendor specific class

    RD_RDG_NAM			= "Read Reading"
    RD_RDG_CTX			= "read_reading"
    RD_RDG_REQ			= 0x4C
    RD_RDG_RPY			= RD_RDG_REQ | 0x80

    def request( self, data, addr=None ):
        if self.RD_RDG_CTX not in data:
            return super( Gauge, self ).request( data, addr=addr )
        data.service	       |= 0x80
        data.status		= 0x00
        data.input		= bytearray( parser.USINT.produce( data.service ) + b'\x00'
                                             + parser.status.produce( data )
                                             + parser.UINT.produce( parser.DINT.tag_type )
                                             + parser.DINT.produce( 1000 + data.read_reading.channel ))
        return True

Gauge.register_specific_service_parser( number=Gauge.RD_RDG_REQ, name=Gauge.RD_RDG_NAM,
    short=Gauge.RD_RDG_CTX, machine=parser.USINT( 'channel', context=Gauge.RD_RDG_CTX,
                                                  extension='.channel', terminal=True ))


class Dial( Gauge ):
    """A Gauge with another class ID; it inherits Gauge's grammar."""
    class_id			= 0x371


def request( service, path, payload ):
    return ( parser.USINT.produce( service )
             + parser.EPATH.produce( {'segment': device.parse_path( path )} ) + payload )


def test_grammar_follows_the_routed_class():
    """A request is parsed with the grammar of the most specific class of the Object its path routes
    to; else (an unknown Tag, or a class with none) with the default, Logix's Read Tag."""
    device.lookup_reset()
    try:
        Gauge( instance_id=1 )
        Dial( instance_id=1 )
        taglist.Template( instance_id=0 )
        device.Identity( instance_id=1 )
        assert parsed( request( 0x4C, "@0x370/1", parser.USINT.produce( 3 ))).read_reading.channel == 3
        assert parsed( request( 0x4C, "@0x371/1", parser.USINT.produce( 4 ))).read_reading.channel == 4
        data			= parsed( request( 0x4C, "@0x6C/5", parser.UDINT.produce( 8 ) + parser.UINT.produce( 100 )))
        assert ( data.read_template.offset, data.read_template.count ) == ( 8, 100 )
        for path in ( "Missing[2]", "@0x01/1" ):
            data		= parsed( request( 0x4C, path, parser.UINT.produce( 2 )))
            assert data.read_tag.elements == 2 and 'read_reading' not in data
    finally:
        device.lookup_reset()


def test_service_names_follow_the_class():
    assert logix.Logix.service_name( 0x4C ) == "Read Tag"
    assert taglist.Template.service_name( 0x4C ) == "Read Template"
    assert Gauge.service_name( 0x4C ) == Dial.service_name( 0x4C ) == "Read Reading"
    assert device.Identity.service_name( 0x4C ) == "Read Tag"	# As it is parsed
    assert device.Object.service[0x4C] == "Read Tag"
    assert device.Object.service_name( 0x0E ) == "Get Attribute Single"
    assert device.Object.service_name( None ) == "(Unknown)"


@pytest.mark.parametrize( "multiple", [ 0, 500 ] )
@pytest.mark.parametrize( "connected", [ False, True ] )
def test_each_class_grammar_for_one_service_code( connected, multiple ):
    """Read Tag, Read Template, and Read Reading (each 0x4C) to Objects of each class, and a Read Tag
    of an unknown Tag, by Unconnected Send or connected requests, alone or in one Multiple Service
    Packet: each request is parsed and answered by its own class."""
    tags			= [ "Counts=DINT[10]", "Pump.Speed=REAL", "Pump.Count=DINT" ]
    pump			= [ s for s in taglist.build( declared( tags )).templates.values()
                                    if s.name == "Pump" ][0]
    with simulator( *tags ) as address:
        Gauge( instance_id=1 )
        Dial( instance_id=1 )
        past_end		= parser.UDINT.produce( 0xFFFF ) + parser.UINT.produce( 100 )
        operations		= list( client.parse_operations( [ "Counts[1-2]", "Missing" ] )) + [
            dict( method='service_code', code=0x4C, path='@0x370/1',
                  data=[ 3 ], tag_type=parser.USINT.tag_type ),
            dict( method='service_code', code=0x4C, path='@0x371/1',
                  data=[ 4 ], tag_type=parser.USINT.tag_type ),
            dict( method='service_code', code=0x4C, path='@0x6C/%d' % pump.template,
                  data=list( bytearray( past_end )), tag_type=parser.USINT.tag_type ),
        ]
        if connected:
            connection		= client.explicit( *address, timeout=5.0, connection_path=None )
        else:
            connection		= client.connector( *address, timeout=5.0 )
        with connection:
            results		= [ ( sts, val ) for _,_,_,_,sts,val in connection.pipeline(
                operations=operations, multiple=multiple, timeout=5.0 ) ]

    counts,missing,gauge,dial,template = results
    assert counts == ( 0x00, [ 0, 0 ] )
    assert missing[0] not in ( 0x00, 0x06 ) and missing[1] is None
    assert gauge == ( 0x00, [ 1003 ] )
    assert dial == ( 0x00, [ 1004 ] )
    assert template == ( ( 0xFF, [ taglist.BEYOND_END ] ), None )	# Read Template past the end
