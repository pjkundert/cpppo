#
# Cpppo -- Communication Protocol Python Parser and Originator
#
# Copyright (c) 2026, Dominion Research & Development Corp.
#
# Cpppo is free software: you can redistribute it and/or modify it under the
# terms of the GNU General Public License as published by the Free Software
# Foundation, either version 3 of the License, or (at your option) any later
# version.  See the LICENSE file at the top of the source tree.
#
# Cpppo is distributed in the hope that it will be useful, but WITHOUT ANY
# WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS FOR
# A PARTICULAR PURPOSE.  See the GNU General Public License for more details.
#

from __future__ import absolute_import, print_function, division

__copyright__                   = "Copyright (c) 2026 Dominion Research & Development Corp."
__license__                     = "Dual License: GPLv3 (or later) and Commercial (see LICENSE)"

"""
enip.pycomm3_test	-- pycomm3's LogixDriver as a counterparty to cpppo's Logix simulator

pycomm3 uploads a Logix controller's identity, program name, tag list and structure templates when
it connects, and then reads and writes Tags by name.  It is an independent implementation of the
client side of these services, so these tests confirm that cpppo's simulator serves them to a client
it did not write.  They are skipped where pycomm3 is not installed (it needs Python 3).
"""

import logging

import pytest

from . import client, logix
from .device_test import simulator

has_pycomm3			= False
try:
    import pycomm3
    has_pycomm3			= True
except Exception:
    pass

pytestmark			= pytest.mark.skipif( not has_pycomm3, reason="Needs pycomm3" )

log				= logging.getLogger( "pycomm3.test" )

TAGS				= [
    "Line.Station[1].Status.State=INT",		"Line.Station[0].Status.State=INT",
    "Line.Station[1].Data.Index=DINT",		"Line.Station[0].Data.Index=DINT",
    "Line.Mixer[1].Recipe=LOGIX_STRING",	"Line.Mixer[0].Recipe=LOGIX_STRING",
    "Line_Speed=REAL",
    "Counts=DINT[10]",
    "Batch=LOGIX_STRING",
    "Enabled=BOOL",
    "Program:Cell_1.Shift.Picks.Done=DINT",
    "Program:Cell_1.Mode=INT",
    "Program:Cell_2.Mode=INT",
]


@pytest.fixture
def plc():
    """A pycomm3 LogixDriver connected to a simulator serving TAGS, with all its tags uploaded."""
    with simulator( *TAGS ) as address:
        with pycomm3.LogixDriver( '%s:%d' % address, init_program_tags=True ) as driver:
            driver.address	= address
            yield driver


def test_pycomm3_open_uploads_identity_and_name( plc ):
    assert plc.connected
    assert plc.info['name'] == 'cpppo'
    assert plc.info['revision']['major'] == 20
    assert plc.info['vendor'] == 'Rockwell Automation/Allen-Bradley'
    assert set( plc.info['programs'] ) == set( [ 'Cell_1', 'Cell_2' ] )


def test_pycomm3_tag_list( plc ):
    tags			= plc.tags
    for name in ( 'Line', 'Line_Speed', 'Counts', 'Batch', 'Enabled',
                  'Program:Cell_1.Shift', 'Program:Cell_1.Mode', 'Program:Cell_2.Mode' ):
        assert name in tags, "%s missing from %r" % ( name, sorted( tags ))

    assert tags['Line_Speed']['tag_type'] == 'atomic'
    assert tags['Line_Speed']['data_type'] == 'REAL'
    assert tags['Line_Speed']['dim'] == 0
    assert tags['Line_Speed']['external_access'] == 'Read/Write'
    assert not tags['Line_Speed']['alias']

    assert tags['Counts']['data_type'] == 'DINT'
    assert tags['Counts']['dim'] == 1
    assert tags['Counts']['dimensions'] == [ 10, 0, 0 ]

    assert tags['Program:Cell_1.Mode']['data_type'] == 'INT'

    # A structure, and the structures within it, are uploaded as templates
    assert tags['Batch']['tag_type'] == 'struct'
    assert tags['Batch']['data_type_name'] == 'STRING'

    line			= tags['Line']
    assert line['tag_type'] == 'struct'
    assert line['dim'] == 0
    members			= line['data_type']['internal_tags']
    assert set( members ) == set( [ 'Station', 'Mixer' ] )
    assert members['Station']['array'] == 2
    assert members['Mixer']['array'] == 2
    station			= members['Station']['data_type']['internal_tags']
    assert set( station ) == set( [ 'Status', 'Data' ] )
    assert station['Status']['data_type']['internal_tags']['State']['data_type'] == 'INT'
    assert station['Data']['data_type']['internal_tags']['Index']['data_type'] == 'DINT'
    assert members['Mixer']['data_type']['internal_tags']['Recipe']['data_type_name'] == 'STRING'


def test_pycomm3_reads_and_writes_atomic_tags( plc ):
    result			= plc.read( 'Line_Speed' )
    assert result and result.type == 'REAL' and result.value == 0.0

    assert plc.write( ( 'Line_Speed', 12.5 ) )
    assert plc.read( 'Line_Speed' ).value == 12.5
    assert plc.write( ( 'Enabled', True ) )
    assert plc.read( 'Enabled' ).value is True
    assert plc.write( ( 'Program:Cell_1.Mode', 7 ) )
    assert plc.read( 'Program:Cell_1.Mode' ).value == 7
    assert plc.read( 'Program:Cell_2.Mode' ).value == 0

    # Read back with cpppo's own client
    with client.connector( *plc.address, timeout=5.0 ) as conn:
        operations		= client.parse_operations( [ 'Line_Speed', 'Program:Cell_1.Mode' ] )
        failed,results		= conn.process( operations=operations, timeout=5.0 )
    assert not failed
    assert results == [ [ 12.5 ], [ 7 ] ]


def test_pycomm3_reads_and_writes_arrays( plc ):
    assert plc.read( 'Counts{10}' ).value == [ 0 ] * 10
    assert plc.write( ( 'Counts{10}', list( range( 10 )) ) )
    assert plc.read( 'Counts{10}' ).value == list( range( 10 ))
    assert plc.read( 'Counts[3]{4}' ).value == [ 3, 4, 5, 6 ]
    assert plc.write( ( 'Counts[3]{2}', [ 33, 44 ] ) )
    assert plc.read( 'Counts{10}' ).value == [ 0, 1, 2, 33, 44, 5, 6, 7, 8, 9 ]
    assert plc.read( 'Counts[3]{4}' ).value == [ 33, 44, 5, 6 ]
    assert plc.write( ( 'Counts[9]', 99 ) )
    assert plc.read( 'Counts[9]' ).value == 99


def test_pycomm3_reads_and_writes_strings( plc ):
    assert plc.read( 'Batch' ).value == ''
    assert plc.write( ( 'Batch', 'Lot 17' ) )
    result			= plc.read( 'Batch' )
    assert result.type == 'STRING' and result.value == 'Lot 17'
    assert plc.write( ( 'Line.Mixer[1].Recipe', 'R-17' ) )
    assert plc.read( 'Line.Mixer[1].Recipe' ).value == 'R-17'
    assert plc.read( 'Line.Mixer[0].Recipe' ).value == ''


def test_pycomm3_reads_and_writes_structure_members( plc ):
    assert plc.write( ( 'Line.Station[1].Status.State', 5 ), ( 'Line.Station[1].Data.Index', 123456 ) )
    assert plc.read( 'Line.Station[1].Status.State' ).value == 5
    assert plc.read( 'Line.Station[1].Data.Index' ).value == 123456
    assert plc.read( 'Line.Station[0].Status.State' ).value == 0
    assert plc.write( ( 'Program:Cell_1.Shift.Picks.Done', 42 ) )

    with client.connector( *plc.address, timeout=5.0 ) as conn:
        operations		= client.parse_operations( [
            'Line.Station[1].Status.State', 'Line.Station[1].Data.Index', 'Program:Cell_1.Shift.Picks.Done' ] )
        failed,results		= conn.process( operations=operations, timeout=5.0 )
    assert not failed
    assert results == [ [ 5 ], [ 123456 ], [ 42 ] ]


def test_pycomm3_writes_a_large_string_array_in_fragments():
    """pycomm3 writes and reads a 60-element STRING array (5,280 bytes) by Write and Read Tag
    Fragmented, cut at its connection size, so the fragments begin and end within elements."""
    names			= [ "Name %02d" % i for i in range( 60 ) ]
    with simulator( "Names=LOGIX_STRING[60]" ) as address:
        with pycomm3.LogixDriver( '%s:%d' % address ) as plc:
            assert plc.write( ( 'Names{60}', names ) )
            assert plc.read( 'Names{60}' ).value == names


@pytest.mark.parametrize( "kind,size,values", [
    ( "INT",	2, [ i * 37 - 9000 for i in range( 700 ) ] ),
    ( "DINT",	4, [ i * 123457 - 30000000 for i in range( 700 ) ] ),
    ( "LINT",	8, [ i * 12345678901 - 3000000000000 for i in range( 700 ) ] ),
    ( "REAL",	4, [ i * 1.5 - 300 for i in range( 700 ) ] ),
] )
def test_pycomm3_writes_large_arrays_in_fragments_within_elements( kind, size, values, monkeypatch ):
    """pycomm3 cuts a large write at its connection size, with no regard to the elements: with an
    odd connection size, its Write Tag Fragmented requests begin and end within elements.  The
    simulator records the offset and length of each fragment it receives: some must begin within
    an element, and together they must be the whole write."""
    fragments			= []
    write_elements		= logix.Logix.write_elements
    def recording( self, attribute, data, context ):
        if data.service == self.WR_FRG_RPY:
            fragments.append( ( data[context].offset, len( self.write_frag_data( data, context ))))
        return write_elements( self, attribute, data, context )
    monkeypatch.setattr( logix.Logix, 'write_elements', recording )

    tag				= 'Big{%d}' % len( values )
    with simulator( "Big=%s[%d]" % ( kind, len( values ))) as address:
        plc			= pycomm3.LogixDriver( '%s:%d' % address )
        plc._cfg['connection_size'] = 501	# Odd: each fragment is part of an element longer
        with plc:
            assert plc.write( ( tag, values ))
            assert plc.read( tag ).value == values
    assert len( fragments ) > 1
    assert any( offset % size for offset,_ in fragments ), \
        "No fragment began within an element: %r" % ( fragments, )
    assert sum( length for _,length in fragments ) == len( values ) * size
