from __future__ import absolute_import
from __future__ import print_function
from __future__ import division

import contextlib
import logging
import threading

import pytest

from ...dotdict import apidict
from ...tools.waits import waitfor
from . import client, device, logix, main

has_pylogix			= False
try:
    import pylogix
    has_pylogix			= True
except Exception:
    pass

log				= logging.getLogger( "dev.test" )


@contextlib.contextmanager
def simulator( *tags, **kwds ):
    """Run an EtherNet/IP Logix simulator serving the tags on a free loopback port, in a thread.
    Yields its (host, port).  Resets cpppo's CIP Objects and Tags before (another test may have left
    some), and afterwards, for the next test."""
    device.lookup_reset()
    logix.setup_reset()
    dict.clear( main.tags )
    control			= apidict( 5.0, {'done': False} )
    server			= threading.Thread( target=main.main, kwargs=dict(
        kwds,
        argv	= [ '--address', '127.0.0.1:0', '--no-udp' ] + list( tags ),
        server	= {'control': control},
    ))
    server.daemon		= True
    server.start()
    try:
        ready,_			= waitfor( lambda: control.get( 'address' ), "simulator address", timeout=5.0 )
        assert ready, "The simulator did not publish its address"
        yield control['address']
    finally:
        control['done']		= True
        server.join( timeout=5.0 )
        device.lookup_reset()
        logix.setup_reset()
        dict.clear( main.tags )


@contextlib.contextmanager
def symbols( *tags ):
    """A symbol table holding just the given tags, each at an arbitrary Attribute."""
    saved			= device.symbol
    device.symbol		= {}
    try:
        for i,tag in enumerate( tags ):
            device.redirect_tag( tag, {'class': 0x02, 'instance': 1, 'attribute': i+1} )
        yield
    finally:
        device.symbol		= saved


def segments( path ):
    return {'segment': device.parse_path( path )}


def test_resolve_structure_member():
    """A Tag may name a member of an element of an array of structures.  The client sends the
    element between symbolic segments: [Line][Station][element 1][Status][State]."""
    with symbols( "Line.Station[1].Status.State", "Line.Station[0].Status.State",
                  "Grid.Cell[1,2].Value", "Counts", "Zones[3]" ):
        path			= segments( "Line.Station[1].Status.State" )
        assert path['segment'] == [
            {'symbolic': 'Line'}, {'symbolic': 'Station'}, {'element': 1},
            {'symbolic': 'Status'}, {'symbolic': 'State'} ]
        assert device.resolve( path, attribute=True ) == (0x02, 1, 1)
        assert device.resolve_element( path ) == (0, )
        assert device.resolve( segments( "Line.Station[0].Status.State" ), attribute=True ) == (0x02, 1, 2)

        # A second element adds a dimension, in Logix form
        path			= {'segment': [
            {'symbolic': 'Grid'}, {'symbolic': 'Cell'}, {'element': 1}, {'element': 2},
            {'symbolic': 'Value'} ]}
        assert device.resolve( path, attribute=True ) == (0x02, 1, 3)
        assert device.resolve_element( path ) == (0, )

        # An element after a known Tag indexes it, as before
        path			= segments( "Counts[7]" )
        assert device.resolve( path, attribute=True ) == (0x02, 1, 4)
        assert device.resolve_element( path ) == (7, )

        # A Tag whose own name ends in an element, if its unsubscripted name is not a Tag
        path			= segments( "Zones[3]" )
        assert device.resolve( path, attribute=True ) == (0x02, 1, 5)
        assert device.resolve_element( path ) == (0, )

        # A member of an element not served is still unknown
        for missing in ( "Line.Station[2].Status.State", "Line.Station.Status.State" ):
            with pytest.raises( AssertionError, match="Unrecognized symbolic name" ):
                device.resolve( segments( missing ), attribute=True )


def test_resolve_numeric_paths_unchanged():
    with symbols( "Counts" ):
        path			= segments( "@0x6B/8/1/5" )
        assert device.resolve( path, attribute=True ) == (0x6B, 8, 1)
        assert device.resolve_element( path ) == (5, )
        assert device.resolve( segments( "@0x02/1" ), attribute=1 ) == (0x02, 1, 1)
        assert device.resolve_element( segments( "@0x02/1" )) == (0, )


def test_read_write_structure_member():
    """cpppo's own client reads and writes members of an array of structures by their Logix names,
    and each element's member is its own Tag."""
    tags			= [ "Line.Station[0].Status.State", "Line.Station[1].Status.State",
                                    "Line.Station[1].Counts" ]
    with simulator( "%s=INT" % tags[0], "%s=INT" % tags[1], "%s=DINT[4]" % tags[2] ) as address:
        with client.connector( *address, timeout=5.0 ) as conn:
            operations		= client.parse_operations( [
                "%s=(INT)7" % tags[1],
                "%s[2]=(DINT)99" % tags[2],
                tags[0], tags[1], "%s[1-3]" % tags[2],
            ] )
            results		= [ val for _,_,_,_,_,val in conn.pipeline( operations=operations ) ]
    assert results == [ True, True, [0], [7], [0, 99, 0] ]


@pytest.mark.skipif( not has_pylogix, reason="Needs pylogix" )
def test_pylogix_structure_member():
    """pylogix reads a member of an element of an array of structures by its Logix name.  It first
    probes the tag's type with the element forced to 0, so element 0's member must be served too."""
    with simulator( "Line.Station[0].Status.State=INT", "Line.Station[1].Status.State=INT" ) as address:
        with pylogix.PLC( address[0] ) as plc:
            plc.Port		= address[1]
            assert plc.Write( "Line.Station[1].Status.State", 3 ).Status == "Success"
            assert plc.Read( "Line.Station[1].Status.State" ).Value == 3
            assert plc.Read( "Line.Station[0].Status.State" ).Value == 0
            assert plc.Read( "Line.Station[2].Status.State" ).Status != "Success"
